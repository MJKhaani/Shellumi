//! Independent credential backup and recovery for signed v3 personal snapshots.
//! Regular Drive sync and Shellumi Server do not use this format.
use crate::{
    group_backup::Inventory, portable_credentials::CredentialInventory, CredentialInventoryBackup,
    HostStore, StorageError, LEGACY_LOCAL_VAULT_ID,
};
use base64::{engine::general_purpose::STANDARD, Engine};
use serde_json::{json, Value};
use shellumi_core::{
    sync::{
        decrypt_entity, drive_groups, revisions::seal_bound_drive_record, SyncEntityType,
        SyncRecord,
    },
    CredentialStore, EncryptedEnvelope, GoogleDriveSyncClient, HttpTransport, SyncVault, VaultId,
    VaultKey, VaultManifest,
};
use std::{collections::BTreeMap, path::Path};
use uuid::Uuid;

/// A downloaded, key-unwrapped recovery that passed the dedicated Drive and
/// inventory integrity checks. The enclosing restore controller owns the
/// destination database path and manifest.
pub struct DriveCredentialRecovery {
    key: VaultKey,
    vault: VaultId,
    backup: CredentialInventoryBackup,
    key_envelope: EncryptedEnvelope,
}

fn invalid(reason: &'static str) -> StorageError {
    tracing::warn!(reason, "Rejected staged Drive credential recovery");
    StorageError::Serialization(reason.into())
}

type LinkProjection = BTreeMap<(String, String), (SyncEntityType, Value)>;

fn canonical_id_is_valid(id: &str) -> bool {
    Uuid::parse_str(id).is_ok_and(|value| !value.is_nil() && value.to_string() == id)
}

// Host and identity creation also emits opaque 256-bit lowercase hex IDs.
// Keep those original IDs in the authenticated inventory (credential AAD
// uses them). Project only the Drive link records to domain-separated UUIDs.
fn projected_id(vault: &str, kind: SyncEntityType, id: &str) -> Result<String, StorageError> {
    if canonical_id_is_valid(id) {
        return Ok(id.to_owned());
    }
    if !matches!(kind, SyncEntityType::Host | SyncEntityType::Identity)
        || id.len() != 64
        || !id
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
    {
        return Err(invalid("Invalid stable inventory ID"));
    }
    let input = format!("shellumi:drive-credential-link:v1:{vault}:{kind}:{id}");
    let hash = ring::digest::digest(&ring::digest::SHA256, input.as_bytes());
    let mut uuid = [0u8; 16];
    uuid.copy_from_slice(&hash.as_ref()[..16]);
    uuid[6] = (uuid[6] & 0x0f) | 0x80; // custom RFC 9562 version 8
    uuid[8] = (uuid[8] & 0x3f) | 0x80; // RFC variant
    Ok(Uuid::from_bytes(uuid).to_string())
}

fn project_links(inventory: &Inventory) -> Result<LinkProjection, StorageError> {
    let mut records = BTreeMap::new();
    let mut insert = |kind: SyncEntityType, id: &str, payload: Value| {
        if !canonical_id_is_valid(id) {
            return Err(invalid("Invalid stable inventory ID"));
        }
        if records
            .insert((kind.to_string(), id.to_owned()), (kind, payload))
            .is_some()
        {
            return Err(invalid("Duplicate staged inventory ID"));
        }
        Ok(())
    };

    let to_identity = |id: &str| projected_id(&inventory.vault_id, SyncEntityType::Identity, id);
    let mut groups = BTreeMap::new();
    for group in &inventory.graph.groups {
        if groups.insert(group.name.as_str(), group.id).is_some() {
            return Err(invalid("Duplicate staged group name"));
        }
        let mut projected = group.clone();
        projected.ssh_identity_sync_id = group
            .ssh_identity_sync_id
            .as_deref()
            .map(to_identity)
            .transpose()?;
        projected.windows_identity_sync_id = group
            .windows_identity_sync_id
            .as_deref()
            .map(to_identity)
            .transpose()?;
        insert(
            SyncEntityType::Group,
            &projected.id.to_string(),
            serde_json::to_value(projected).map_err(|_| invalid("Invalid staged group record"))?,
        )?;
    }
    for identity in &inventory.identities {
        let id = identity
            .sync_id
            .as_deref()
            .ok_or_else(|| invalid("A staged identity has no stable ID"))?;
        let id = to_identity(id)?;
        insert(
            SyncEntityType::Identity,
            &id,
            json!({"sync_id": id, "auth_method": identity.auth_method}),
        )?;
    }
    for host in &inventory.hosts {
        let group = host
            .group_name
            .as_deref()
            .map(|name| {
                groups
                    .get(name)
                    .ok_or_else(|| invalid("Missing staged host group"))
            })
            .transpose()?;
        let id = projected_id(&inventory.vault_id, SyncEntityType::Host, &host.sync_id)?;
        let identity = host
            .identity_sync_id
            .as_deref()
            .map(to_identity)
            .transpose()?;
        insert(
            SyncEntityType::Host,
            &id,
            json!({
                "sync_id": id,
                "protocol": host.protocol,
                "identity_sync_id": identity,
                "group_sync_id": group
            }),
        )?;
    }
    Ok(records)
}

impl HostStore {
    /// Publish an explicitly requested credential backup outside ordinary Drive sync.
    pub async fn create_drive_credential_backup<T: HttpTransport>(
        &self,
        drive: &GoogleDriveSyncClient<T>,
        token: &str,
        key: &VaultKey,
        backup_password: &str,
        credentials: &dyn CredentialStore,
    ) -> Result<String, StorageError> {
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap_or_default()
            .as_secs();
        let candidate = self
            .stage_drive_credential_recovery(
                key,
                backup_password,
                credentials,
                &Uuid::new_v4().to_string(),
                now,
            )
            .await?;
        // Verify the full semantic projection before the first provider write.
        Self::verify_credential_candidate(self.vault_id(), &candidate, key)?;
        drive
            .publish_credential_backup(token, self.vault_id(), &candidate, key)
            .map_err(Into::into)
    }

    fn verify_credential_candidate(
        vault: &VaultId,
        snapshot: &SyncVault,
        key: &VaultKey,
    ) -> Result<(), StorageError> {
        inventory_for_snapshot(vault, snapshot, key).map(|_| ())
    }

    /// Prepare an immutable first-publication candidate, without uploading it.
    /// Only an encrypted local default personal vault and the allowlisted
    /// credentials in the portable inventory can be staged.
    pub async fn stage_drive_credential_recovery(
        &self,
        key: &VaultKey,
        vault_password: &str,
        credentials: &dyn CredentialStore,
        device_id: &str,
        now: u64,
    ) -> Result<SyncVault, StorageError> {
        if device_id.trim().is_empty() {
            return Err(invalid("A staging device ID is required"));
        }
        let vault = self.vault_id();
        let wrapper = key.wrap_with_password(vault, vault_password)?;
        self.connection.execute("BEGIN", ()).await?;
        let prepared = async {
            let fingerprint = ring::digest::digest(&ring::digest::SHA256, key.expose_bytes());
            if vault.as_str() != LEGACY_LOCAL_VAULT_ID
                || !self.database_key_fingerprint.as_ref().is_some_and(|value| value.as_ref() == fingerprint.as_ref())
                || self.connection.query(
                    "SELECT 1 FROM vault_contexts WHERE id = ?1 AND server_connection_id IS NULL AND server_vault_id IS NULL",
                    (vault.as_str(),),
                ).await?.next().await?.is_none()
            {
                return Err(invalid("A credential backup requires the original key of a local default personal vault"));
            }
            let inventory = self.build_inventory(true).await?;
            let links = project_links(&inventory)?;
            let credentials = self.collect_portable_credentials(key, credentials).await?;
            let backup = CredentialInventoryBackup::seal(
                vault,
                key,
                CredentialInventory {
                    inventory,
                    credentials,
                },
            )?;
            Ok((links, backup))
        }
        .await;
        let (links, backup) = self.finish_credential_inventory(prepared).await?;
        let mut snapshot = SyncVault::new(vault.as_str(), now);
        snapshot.schema_version = drive_groups::SNAPSHOT_SCHEMA;
        snapshot.key_envelope = Some(wrapper);
        snapshot.staged_credential_inventory = Some(backup.envelope);
        for ((_, id), (kind, payload)) in links {
            let envelope = seal_bound_drive_record(key, vault, kind, &id, &payload)?;
            snapshot
                .records
                .push(SyncRecord::new(id, kind, 1, device_id, now, envelope));
        }
        snapshot.prepare_cloud_revision(key)?;
        if let Some(state) = snapshot.cloud_state.as_mut() {
            state.version = drive_groups::STATE_FORMAT;
        }
        snapshot.sign_publication(key, vec![])?;
        drive_groups::DriveGroupInventory::open(&snapshot, vault, key)?;
        tracing::debug!(
            records = snapshot.records.len(),
            "Prepared staged Drive recovery; no upload"
        );
        Ok(snapshot)
    }
}

impl DriveCredentialRecovery {
    /// Read through the Drive adapter, never writing to the provider. Reject
    /// old/mixed histories, wrong keys, and snapshots that do not match the
    /// caller's trusted publication ID before exposing the recovered key.
    pub fn download<T: HttpTransport>(
        drive: &GoogleDriveSyncClient<T>,
        token: &str,
        vault: &VaultId,
        password: &str,
        trusted_publication: &str,
    ) -> Result<Self, StorageError> {
        if vault.as_str() != LEGACY_LOCAL_VAULT_ID {
            return Err(invalid("Staged recovery requires a personal default vault"));
        }
        let (snapshot, key) = drive.download_staged_credential_recovery(
            token,
            vault,
            password,
            trusted_publication,
        )?;
        Self::from_verified_snapshot(vault, snapshot, key)
    }

    /// Read a named, independent appData backup using the saved backup code.
    pub fn download_backup<T: HttpTransport>(
        drive: &GoogleDriveSyncClient<T>,
        token: &str,
        vault: &VaultId,
        password: &str,
        backup_code: &str,
    ) -> Result<Self, StorageError> {
        if vault.as_str() != LEGACY_LOCAL_VAULT_ID {
            return Err(invalid(
                "Credential backup requires a personal default vault",
            ));
        }
        let (snapshot, key) =
            drive.download_credential_backup(token, vault, password, backup_code)?;
        Self::from_verified_snapshot(vault, snapshot, key)
    }

    /// Recover the same immutable credential publication from an explicitly
    /// selected local file. Require the trusted backup code separately from
    /// the file, then verify the authenticated revision and inventory links.
    pub fn from_local_snapshot(
        snapshot: SyncVault,
        password: &str,
        expected_publication: &str,
    ) -> Result<Self, StorageError> {
        let vault = VaultId::new(LEGACY_LOCAL_VAULT_ID).map_err(StorageError::InvalidVaultIdentity)?;
        if expected_publication.len() != 64
            || !expected_publication
                .bytes()
                .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
            || snapshot.vault_id != vault.as_str()
            || snapshot.schema_version != drive_groups::SNAPSHOT_SCHEMA
            || snapshot.encrypted_directory.is_some()
            || snapshot.staged_credential_inventory.is_none()
            || snapshot.publication_id()? != expected_publication
            || !snapshot.cloud_state.as_ref().is_some_and(|state| {
                state.version == drive_groups::STATE_FORMAT
                    && state.base_publications.is_empty()
                    && state
                        .publication
                        .as_ref()
                        .is_some_and(|publication| publication.cloud)
            })
        {
            return Err(invalid("Unsupported or incorrect local credential backup"));
        }
        let envelope = snapshot
            .key_envelope
            .as_ref()
            .ok_or_else(|| invalid("Missing wrapped backup key"))?;
        shellumi_core::sync::revisions::validate_key_envelope(vault.as_str(), envelope)?;
        let key = VaultKey::unwrap_with_password(&vault, password, envelope)?;
        drive_groups::DriveGroupInventory::open(&snapshot, &vault, &key)?;
        Self::from_verified_snapshot(&vault, snapshot, key)
    }

    fn from_verified_snapshot(
        vault: &VaultId,
        snapshot: SyncVault,
        key: VaultKey,
    ) -> Result<Self, StorageError> {
        let backup = inventory_for_snapshot(vault, &snapshot, &key)?;
        let key_envelope = snapshot
            .key_envelope
            .ok_or_else(|| invalid("Missing wrapped backup key"))?;
        tracing::debug!("Authenticated Drive credential backup");
        Ok(Self {
            key,
            vault: vault.clone(),
            backup,
            key_envelope,
        })
    }

    /// Restore to a fresh path via staging. The checkpointed DB and manifest
    /// are installed create-only; an existing device is never overwritten.
    pub async fn install_fresh_default(
        &self,
        target_db: &Path,
        manifest_path: &Path,
        credentials: &dyn CredentialStore,
    ) -> Result<String, StorageError> {
        let rejected = || invalid("Credential backup restore requires an empty local destination");
        if target_db.try_exists().map_err(|_| rejected())?
            || manifest_path.try_exists().map_err(|_| rejected())?
        {
            return Err(rejected());
        }
        let db_dir = target_db.parent().ok_or_else(rejected)?;
        let manifest_dir = manifest_path.parent().ok_or_else(rejected)?;
        let prepare = || invalid("Could not prepare fresh credential backup destination");
        std::fs::create_dir_all(db_dir).map_err(|_| prepare())?;
        std::fs::create_dir_all(manifest_dir).map_err(|_| prepare())?;
        let stage = tempfile::tempdir_in(db_dir).map_err(|_| prepare())?;
        let manifest_stage = tempfile::tempdir_in(manifest_dir).map_err(|_| prepare())?;
        let db = stage.path().join("restore.db");
        let portable_manifest = manifest_stage.path().join("restore.manifest.json");
        let db_path = db.to_str().ok_or_else(prepare)?;
        let recovery_code = VaultKey::generate_recovery_code()?;
        let mut manifest = VaultManifest::new(
            self.vault.as_str().to_owned(),
            "Default Vault".into(),
            self.key_envelope.clone(),
            None,
            false,
        );
        manifest.set_recovery_key(&self.key, &recovery_code)?;
        manifest.save_new_to_path(&portable_manifest)?;

        let mut store = HostStore::open_with_key(db_path, Some(&self.key)).await?;
        let new_refs = store
            .restore_credential_inventory_with_refs(&self.key, credentials, &self.backup)
            .await?;
        let installed = async {
            {
                let mut rows = store
                    .connection
                    .query("PRAGMA wal_checkpoint(TRUNCATE)", ())
                    .await?;
                while let Some(row) = rows.next().await? {
                    if row.get::<i64>(0)? != 0 {
                        return Err(prepare());
                    }
                }
            }
            drop(store);
            // Windows FlushFileBuffers needs a writable file handle. This is
            // the private staged DB; opening it this way never truncates it.
            std::fs::OpenOptions::new()
                .write(true)
                .open(&db)
                .and_then(|file| file.sync_all())
                .map_err(|error| {
                    tracing::warn!(kind = ?error.kind(), os_code = ?error.raw_os_error(), "Staged credential backup DB flush failed");
                    invalid("Could not flush the staged credential backup database")
                })?;
            std::fs::hard_link(&portable_manifest, manifest_path).map_err(|_| rejected())?;
            if std::fs::hard_link(&db, target_db).is_err() {
                // Remove only a manifest this request installed and still owns.
                if same_file::is_same_file(&portable_manifest, manifest_path).unwrap_or(false)
                    && std::fs::remove_file(manifest_path).is_err()
                {
                    tracing::warn!("Unable to undo a staged credential backup manifest");
                }
                return Err(rejected());
            }
            #[cfg(unix)]
            for dir in [manifest_dir, db_dir] {
                if std::fs::File::open(dir)
                    .and_then(|file| file.sync_all())
                    .is_err()
                {
                    tracing::warn!(
                        "Unable to sync directory after credential restore installation"
                    );
                }
            }
            Ok(())
        }
        .await;
        if installed.is_err() {
            cleanup_restored_refs(credentials, &self.vault, new_refs);
        }
        installed?;
        tracing::info!("Installed fresh personal vault from a Drive credential backup");
        Ok(recovery_code)
    }

    /// Used by the restore controller to open a fresh encrypted destination.
    pub fn key(&self) -> &VaultKey {
        &self.key
    }

    /// Installs the checked inventory and credentials transactionally into a
    /// fresh database initialized with this original key. Live sync is not enabled.
    pub async fn restore_into(
        &self,
        store: &mut HostStore,
        credentials: &dyn CredentialStore,
    ) -> Result<(), StorageError> {
        if store.vault_id() != &self.vault {
            return Err(invalid("Restore destination belongs to a different vault"));
        }
        store
            .restore_credential_inventory(&self.key, credentials, &self.backup)
            .await
    }
}

fn inventory_for_snapshot(
    vault: &VaultId,
    snapshot: &SyncVault,
    key: &VaultKey,
) -> Result<CredentialInventoryBackup, StorageError> {
    let envelope = snapshot
        .staged_credential_inventory
        .clone()
        .ok_or_else(|| invalid("Staged recovery has no credential inventory"))?;
    let backup = CredentialInventoryBackup::from_staged_envelope(vault, envelope);
    let payload = backup.open(vault, key)?;
    let mut expected = project_links(&payload.inventory)?;
    let record_key = shellumi_core::SecretString::new(STANDARD.encode(key.expose_bytes()));
    for record in &snapshot.records {
        let (_, link) = expected
            .remove(&(record.entity_type.to_string(), record.object_id.clone()))
            .ok_or_else(|| invalid("Unsupported or duplicate staged recovery record"))?;
        let envelope = record
            .envelope
            .as_ref()
            .filter(|_| !record.deleted)
            .ok_or_else(|| invalid("Staged recovery cannot apply deleted records"))?;
        if decrypt_entity::<Value>(record_key.expose_secret(), envelope)? != link {
            return Err(invalid(
                "Staged inventory disagrees with its authenticated links",
            ));
        }
    }
    if !expected.is_empty() {
        return Err(invalid("Staged recovery is missing inventory links"));
    }
    Ok(backup)
}

fn cleanup_restored_refs(
    credentials: &dyn CredentialStore,
    vault: &VaultId,
    refs: impl IntoIterator<Item = String>,
) {
    let scoped = shellumi_core::VaultCredentialStore::new(credentials, vault);
    for reference in refs {
        if scoped.delete(&reference).is_err() {
            tracing::warn!("Unable to clean up a staged credential reference");
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn drive_link_projection_handles_both_generated_id_shapes_without_guessing() {
        let uuid = Uuid::from_u128(1).to_string();
        assert_eq!(
            projected_id("vault", SyncEntityType::Host, &uuid).unwrap(),
            uuid
        );
        let original = "a1".repeat(32);
        let host = projected_id("vault", SyncEntityType::Host, &original).unwrap();
        assert!(canonical_id_is_valid(&host));
        assert_eq!(
            projected_id("vault", SyncEntityType::Host, &original).unwrap(),
            host
        );
        assert_ne!(
            projected_id("vault", SyncEntityType::Identity, &original).unwrap(),
            host
        );
        assert_ne!(
            projected_id("foreign", SyncEntityType::Host, &original).unwrap(),
            host
        );
        assert!(projected_id("vault", SyncEntityType::Group, &original).is_err());
        assert!(projected_id("vault", SyncEntityType::Host, "vault:host:2").is_err());
    }
}
