//! Staged read-only Drive recovery of the first signed v3 personal snapshot.
//! No active Drive writer, setup wizard, or server path calls this adapter.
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
    CredentialStore, GoogleDriveSyncClient, HttpTransport, SyncVault, VaultId, VaultKey,
};
use std::collections::BTreeMap;
use uuid::Uuid;

/// A downloaded, key-unwrapped recovery that passed the dedicated Drive and
/// inventory integrity checks. The enclosing restore controller owns the
/// destination database path and manifest.
pub struct DriveCredentialRecovery {
    key: VaultKey,
    vault: VaultId,
    backup: CredentialInventoryBackup,
}

fn invalid(reason: &'static str) -> StorageError {
    tracing::warn!(reason, "Rejected staged Drive credential recovery");
    StorageError::Serialization(reason.into())
}

type LinkProjection = BTreeMap<(String, String), (SyncEntityType, Value)>;

fn canonical_id(id: &str) -> Result<(), StorageError> {
    let value = Uuid::parse_str(id).map_err(|_| invalid("Invalid stable inventory ID"))?;
    if value.is_nil() || value.to_string() != id {
        return Err(invalid("Invalid stable inventory ID"));
    }
    Ok(())
}

fn project_links(inventory: &Inventory) -> Result<LinkProjection, StorageError> {
    let mut records = BTreeMap::new();
    let mut insert = |kind: SyncEntityType, id: &str, payload: Value| {
        canonical_id(id)?;
        if records
            .insert((kind.to_string(), id.to_owned()), (kind, payload))
            .is_some()
        {
            return Err(invalid("Duplicate staged inventory ID"));
        }
        Ok(())
    };

    let mut groups = BTreeMap::new();
    for group in &inventory.graph.groups {
        if groups.insert(group.name.as_str(), group.id).is_some() {
            return Err(invalid("Duplicate staged group name"));
        }
        insert(
            SyncEntityType::Group,
            &group.id.to_string(),
            serde_json::to_value(group).map_err(|_| invalid("Invalid staged group record"))?,
        )?;
    }
    for identity in &inventory.identities {
        let id = identity
            .sync_id
            .as_deref()
            .ok_or_else(|| invalid("A staged identity has no stable ID"))?;
        insert(
            SyncEntityType::Identity,
            id,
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
        insert(
            SyncEntityType::Host,
            &host.sync_id,
            json!({
                "sync_id": host.sync_id,
                "protocol": host.protocol,
                "identity_sync_id": host.identity_sync_id,
                "group_sync_id": group
            }),
        )?;
    }
    Ok(records)
}

impl HostStore {
    /// Prepare an immutable first-publication candidate, without uploading it.
    /// Only the encrypted local default personal vault and the allowlisted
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
            self.ensure_credential_backup_key(key).await?;
            let inventory = self.build_inventory().await?;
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
        let envelope = snapshot
            .staged_credential_inventory
            .ok_or_else(|| invalid("Staged recovery has no credential inventory"))?;
        let backup = CredentialInventoryBackup::from_staged_envelope(vault, envelope);
        let payload = backup.open(vault, &key)?;
        let mut expected = project_links(&payload.inventory)?;
        let record_key = shellumi_core::SecretString::new(STANDARD.encode(key.expose_bytes()));
        for record in snapshot.records {
            let (_, link) = expected
                .remove(&(record.entity_type.to_string(), record.object_id))
                .ok_or_else(|| invalid("Unsupported or duplicate staged recovery record"))?;
            let envelope = record
                .envelope
                .filter(|_| !record.deleted)
                .ok_or_else(|| invalid("Staged recovery cannot apply deleted records"))?;
            if decrypt_entity::<Value>(record_key.expose_secret(), &envelope)? != link {
                return Err(invalid(
                    "Staged inventory disagrees with its authenticated links",
                ));
            }
        }
        if !expected.is_empty() {
            return Err(invalid("Staged recovery is missing inventory links"));
        }
        tracing::debug!("Authenticated staged Drive credential recovery");
        Ok(Self {
            key,
            vault: vault.clone(),
            backup,
        })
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
