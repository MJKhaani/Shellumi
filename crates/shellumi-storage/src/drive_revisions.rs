//! Local encrypted protocol cache; no keys or credential values are serialized.
use super::*;
use base64::Engine;
use shellumi_core::sync::revisions::{
    key_content, metadata_content, revision_key, CloudState, RevisionHistory, REVISION_VERSION,
};
use std::collections::BTreeMap;

#[derive(serde::Serialize, serde::Deserialize)]
struct Cache {
    vault: shellumi_core::SyncVault,
    digests: BTreeMap<String, String>,
}

fn cache_id(id: &str) -> String {
    format!("drive_revision_state:{id}")
}
fn password_format_id(id: &str) -> String {
    format!("drive_password_format_accepted:{id}")
}
fn record_id(record: &shellumi_core::SyncRecord) -> String {
    format!("{}:{}", record.entity_type, record.object_id)
}
fn payload_digest(
    record: &shellumi_core::SyncRecord,
    pass: &str,
    key: &shellumi_core::VaultKey,
) -> Result<String, StorageError> {
    if record.deleted {
        return Ok("deleted".into());
    }
    let envelope = record
        .envelope
        .as_ref()
        .ok_or_else(|| StorageError::Serialization("Live sync record lacks ciphertext".into()))?;
    let payload = shellumi_core::decrypt_entity::<serde_json::Value>(
        &base64::engine::general_purpose::STANDARD.encode(key.expose_bytes()),
        envelope,
    )
    .or_else(|_| shellumi_core::decrypt_entity(pass, envelope))
    .or_else(|_| shellumi_core::decrypt_entity(&hex::encode(key.expose_bytes()), envelope))?;
    let bytes =
        serde_json::to_vec(&payload).map_err(|e| StorageError::Serialization(e.to_string()))?;
    Ok(hex::encode(ring::digest::digest(
        &ring::digest::SHA256,
        &bytes,
    )))
}

fn error(message: &str) -> StorageError {
    tracing::warn!(reason = message, "Rejected local cloud revision transition");
    StorageError::Serialization(message.into())
}

impl HostStore {
    /// Check and apply under one write transaction so an unattended sync
    /// cannot replace edits committed during its outbound network round trip.
    pub async fn apply_automatic_drive_snapshot(
        &mut self,
        pass: &str,
        device_id: &str,
        key: &shellumi_core::VaultKey,
        baseline: &shellumi_core::SyncVault,
        incoming: &shellumi_core::SyncVault,
        still_enabled: impl Fn() -> Result<(), shellumi_core::SyncError>,
    ) -> Result<ImportVaultSummary, StorageError> {
        still_enabled()?;
        if incoming.key_envelope != baseline.key_envelope
            || incoming.cloud_state.as_ref().map(|state| &state.key)
                != baseline.cloud_state.as_ref().map(|state| &state.key)
        {
            return Err(error("Drive contains a different vault unlock revision. Run manual sync to review that change."));
        }
        self.connection.execute("BEGIN IMMEDIATE", ()).await?;
        let result = async {
            let observed = self.export_vault_with_passwords(pass, device_id, key).await?;
            let digests = |vault: &shellumi_core::SyncVault| {
                vault.records.iter().map(|record| {
                    Ok((record_id(record), payload_digest(record, pass, key)?))
                }).collect::<Result<BTreeMap<_, _>, StorageError>>()
            };
            if baseline.vault_id != observed.vault_id
                || baseline.key_envelope != observed.key_envelope
                || baseline.encrypted_directory != observed.encrypted_directory
                || digests(baseline)? != digests(&observed)?
            {
                return Err(error("Local vault changed during automatic sync. Local edits were kept; retry synchronization."));
            }
            still_enabled()?;
            let summary = self.import_vault_in_transaction(pass, incoming).await?;
            if !summary.errors.is_empty() {
                return Err(error("Automatic Drive import had unresolved records. Run manual sync to review."));
            }
            still_enabled()?;
            self.connection.execute("COMMIT", ()).await?;
            Ok(summary)
        }.await;
        if result.is_err() {
            if let Err(rollback) = self.connection.execute("ROLLBACK", ()).await {
                tracing::warn!(%rollback, "Automatic Drive import rollback did not complete");
            }
        }
        result
    }

    async fn drive_cache(&self) -> Result<Option<Cache>, StorageError> {
        self.get_encrypted_vault_directory(&cache_id(self.vault_id().as_str()))
            .await?
            .map(|json| {
                serde_json::from_str(&json)
                    .map_err(|_| error("Invalid encrypted drive revision cache"))
            })
            .transpose()
    }

    /// Format floor advances only after accepting an authenticated publication.
    async fn accepted_drive_schema(&self) -> Result<u32, StorageError> {
        use shellumi_core::sync::{VAULT_PASSWORD_SNAPSHOT_SCHEMA, VAULT_SSH_KEY_SNAPSHOT_SCHEMA};
        Ok(
            match self
                .get_encrypted_vault_directory(&password_format_id(self.vault_id().as_str()))
                .await?
                .as_deref()
            {
                Some("v5") => VAULT_SSH_KEY_SNAPSHOT_SCHEMA,
                Some("v4") => VAULT_PASSWORD_SNAPSHOT_SCHEMA,
                _ => 0,
            },
        )
    }

    pub async fn drive_password_format_accepted(&self) -> Result<bool, StorageError> {
        Ok(shellumi_core::sync::drive_schema_has_credentials(
            self.accepted_drive_schema().await?,
        ))
    }

    pub(super) async fn drive_key_snapshot_required(&self) -> Result<bool, StorageError> {
        Ok(self.accepted_drive_schema().await?
            >= shellumi_core::sync::VAULT_SSH_KEY_SNAPSHOT_SCHEMA
            || crate::portable_ssh_keys::contains_portable_ssh_keys(
                &self.connection,
                self.vault_id().as_str(),
            )
            .await?)
    }

    async fn save_drive_cache(
        &self,
        vault: &shellumi_core::SyncVault,
        pass: &str,
        key: &shellumi_core::VaultKey,
    ) -> Result<(), StorageError> {
        let mut digests = BTreeMap::new();
        for record in &vault.records {
            digests.insert(record_id(record), payload_digest(record, pass, key)?);
        }
        let json = serde_json::to_string(&Cache {
            vault: vault.clone(),
            digests,
        })
        .map_err(|e| StorageError::Serialization(e.to_string()))?;
        self.connection.execute("INSERT INTO vault_directories(id,encrypted_data) VALUES (?1,?2) ON CONFLICT(id) DO UPDATE SET encrypted_data=excluded.encrypted_data",(cache_id(&vault.vault_id),json)).await?;
        Ok(())
    }

    pub(super) async fn prepare_drive_export(
        &self,
        vault: &mut shellumi_core::SyncVault,
        pass: &str,
        manifest: Option<&shellumi_core::VaultManifest>,
    ) -> Result<(), StorageError> {
        if vault.schema_version < self.accepted_drive_schema().await? {
            return Err(error(
                "This vault cannot publish an older password-free snapshot format.",
            ));
        }
        let key = revision_key(vault, pass)?;
        let has_vault_key =
            vault.key_envelope.is_some() || hex::decode(pass).is_ok_and(|bytes| bytes.len() == 32);
        if self.vault_id().as_str() == LEGACY_LOCAL_VAULT_ID && has_vault_key {
            let directory = self.build_vault_directory().await?;
            vault.encrypted_directory = Some(
                self.save_vault_directory_from_model(self.vault_id(), &key, &directory)
                    .await?,
            );
        }
        let cached = self.drive_cache().await?;
        if let Some(cache) = &cached {
            if cache.vault.vault_id != vault.vault_id {
                return Err(error("Revision cache belongs to another vault"));
            }
            cache.vault.validate_cloud_revision(&key, false)?;
            vault.cloud_state = cache.vault.cloud_state.clone();
        }
        if let Some(manifest) = manifest {
            if manifest.vault_id != vault.vault_id {
                return Err(error("Portable manifest belongs to another vault"));
            }
            if let Some(history) = &manifest.key_revision {
                history.verify(&vault.vault_id, "key", &key)?;
                if history.content() != key_content(&vault.key_envelope)? {
                    return Err(error(
                        "Manifest envelope does not match its authenticated revision",
                    ));
                }
                if let Some(state) = vault.cloud_state.as_mut() {
                    if state.key.contains(&history.head) && state.key.head != history.head {
                        return Err(error("Portable manifest is older than the accepted cloud envelope; reload/recover it before syncing"));
                    }
                    state.key = history.clone();
                } else {
                    vault.cloud_state = Some(CloudState {
                        version: REVISION_VERSION,
                        key: history.clone(),
                        metadata: RevisionHistory::root(
                            &vault.vault_id,
                            "metadata",
                            metadata_content(vault)?,
                            &key,
                        )?,
                        base_publications: Vec::new(),
                        publication: None,
                    });
                }
            } else if cached
                .as_ref()
                .is_some_and(|c| c.vault.key_envelope != vault.key_envelope)
            {
                return Err(error("Unversioned manifest attempted to replace an accepted envelope; change the password using the current manifest"));
            }
        } else if cached
            .as_ref()
            .is_some_and(|c| c.vault.key_envelope != vault.key_envelope)
        {
            return Err(error(
                "Unversioned key envelope cannot replace a known revision",
            ));
        }
        vault.prepare_cloud_revision(&key)?;
        let mut digests = BTreeMap::new();
        for record in &mut vault.records {
            let id = record_id(record);
            let digest = payload_digest(record, pass, &key)?;
            if let Some(cache) = &cached {
                if let Some(previous) = cache.vault.records.iter().find(|r| record_id(r) == id) {
                    if cache.digests.get(&id) == Some(&digest) {
                        record.version = previous.version;
                        record.updated_at = previous.updated_at;
                        record.device_id = previous.device_id.clone();
                    } else {
                        record.version = previous
                            .version
                            .checked_add(1)
                            .ok_or_else(|| error("Record revision exhausted"))?;
                    }
                }
            }
            digests.insert(id, digest);
        }
        if let Some(cache) = &cached {
            for previous in &cache.vault.records {
                if !digests.contains_key(&record_id(previous)) {
                    let mut deleted = previous.clone();
                    if !deleted.deleted {
                        deleted.version = deleted
                            .version
                            .checked_add(1)
                            .ok_or_else(|| error("Record revision exhausted"))?;
                        deleted.deleted = true;
                        deleted.envelope = None;
                    }
                    vault.records.push(deleted);
                }
            }
        }
        let parents = vault
            .cloud_state
            .as_ref()
            .ok_or_else(|| error("Missing prepared cloud state"))?
            .base_publications
            .clone();
        vault.sign_local_snapshot(&key, parents)?;
        self.save_drive_cache(vault, pass, &key).await?;
        if let Some(manifest) = manifest {
            if manifest.key_revision.is_none() {
                let mut upgraded = manifest.clone();
                upgraded.key_revision = vault.cloud_state.as_ref().map(|s| s.key.clone());
                if let Some(path) = &self.db_path {
                    let path = shellumi_core::VaultManifest::manifest_path_for_vault(
                        std::path::Path::new(path),
                        self.vault_id(),
                    );
                    // Use the same path selected by export (portable sibling fallback).
                    let actual = if path.exists() {
                        path
                    } else {
                        std::path::PathBuf::from(format!(
                            "{}.manifest",
                            self.db_path.as_deref().unwrap_or_default()
                        ))
                    };
                    upgraded.save_to_path(&actual)?;
                }
            }
        }
        Ok(())
    }

    /// Validate high-water marks before any local data or manifest replacement.
    pub(super) async fn validate_drive_import(
        &self,
        vault: &shellumi_core::SyncVault,
        pass: &str,
    ) -> Result<Option<shellumi_core::VaultKey>, StorageError> {
        if vault.vault_id != self.vault_id().as_str() {
            return Err(error("Sync import vault ownership mismatch"));
        }
        if vault.schema_version < self.accepted_drive_schema().await? {
            return Err(error(
                "An older snapshot cannot replace this vault's accepted credential format.",
            ));
        }
        let cache = self.drive_cache().await?;
        if vault.cloud_state.is_none() {
            if cache.is_some() {
                return Err(error(
                    "Legacy snapshot cannot roll back authenticated cloud state",
                ));
            }
            if let Some(db) = &self.db_path {
                let path = shellumi_core::VaultManifest::manifest_path_for_vault(
                    std::path::Path::new(db),
                    self.vault_id(),
                );
                if path.exists()
                    && shellumi_core::VaultManifest::load_from_path(&path)?
                        .key_revision
                        .is_some()
                {
                    return Err(error(
                        "Unversioned import cannot replace a revisioned local manifest",
                    ));
                }
            }
            return Ok(None);
        }
        let key = match revision_key(vault, pass) {
            Ok(key) => key,
            Err(original) => {
                if let Some(cache) = &cache {
                    revision_key(&cache.vault, pass)?
                } else {
                    return Err(original.into());
                }
            }
        };
        vault.validate_cloud_revision(&key, false)?;
        if vault
            .cloud_state
            .as_ref()
            .is_some_and(|s| s.publication.is_none())
        {
            return Err(error("Unsigned revised snapshot cannot be imported"));
        }
        if let Some(cache) = &cache {
            cache.vault.validate_cloud_revision(&key, false)?;
            let old = cache
                .vault
                .cloud_state
                .as_ref()
                .ok_or_else(|| error("Missing cache revisions"))?;
            let new = vault
                .cloud_state
                .as_ref()
                .ok_or_else(|| error("Missing imported revisions"))?;
            if !new.key.contains(&old.key.head) || !new.metadata.contains(&old.metadata.head) {
                return Err(error("Stale or divergent envelope/metadata import requires explicit conflict resolution"));
            }
        }
        if let Some(path) = &self.db_path {
            let manifest_path = shellumi_core::VaultManifest::manifest_path_for_vault(
                std::path::Path::new(path),
                self.vault_id(),
            );
            if manifest_path.exists() {
                let manifest = shellumi_core::VaultManifest::load_from_path(&manifest_path)?;
                if let Some(old) = &manifest.key_revision {
                    old.verify(&vault.vault_id, "key", &key)?;
                    if !vault
                        .cloud_state
                        .as_ref()
                        .ok_or_else(|| error("Missing imported revision"))?
                        .key
                        .contains(&old.head)
                    {
                        return Err(error(
                            "Remote envelope would roll back a local password change",
                        ));
                    }
                }
            }
        }
        Ok(Some(key))
    }

    /// Tombstones have no payload. Only remove a vault key if the last
    /// authenticated local publication binds that tombstone to its stable ID.
    pub(super) async fn apply_drive_ssh_key_deletions(
        &self,
        incoming: &shellumi_core::SyncVault,
        pass: &str,
        key: &shellumi_core::VaultKey,
        live_ids: &std::collections::BTreeSet<(String, String)>,
    ) -> Result<(), StorageError> {
        use shellumi_core::SyncEntityType::Identity;
        let Some(cache) = self.drive_cache().await? else {
            return Ok(());
        };
        let encoded_key = zeroize::Zeroizing::new(
            base64::engine::general_purpose::STANDARD.encode(key.expose_bytes()),
        );
        for deleted in incoming
            .records
            .iter()
            .filter(|record| record.deleted && record.entity_type == Identity)
        {
            let Some(previous) = cache.vault.records.iter().find(|prior| {
                prior.entity_type == Identity
                    && prior.object_id == deleted.object_id
                    && !prior.deleted
                    && prior.version < deleted.version
            }) else {
                continue;
            };
            let envelope = previous
                .envelope
                .as_ref()
                .ok_or_else(|| error("Missing cached identity envelope"))?;
            let payload: serde_json::Value = shellumi_core::decrypt_entity(
                if envelope.salt.is_empty() && envelope.kdf_iterations == 0 {
                    &encoded_key
                } else {
                    pass
                },
                envelope,
            )?;
            let crate::portable_ssh_keys::DriveSshKeyUpdate::Replace(previous_key) =
                crate::portable_ssh_keys::DriveSshKeyUpdate::decode(
                    cache.vault.schema_version,
                    &payload,
                )?
            else {
                continue;
            };
            let stable = payload
                .get("sync_id")
                .and_then(|value| value.as_str())
                .ok_or_else(|| error("Missing portable key identity ID"))?;
            if live_ids.contains(&(Identity.to_string(), stable.to_owned())) {
                continue; // A rename has a tombstone and a live record for the same ID.
            }
            let row = self
                .connection
                .query(
                    "SELECT id FROM identities WHERE sync_id = ?1 AND vault_id = ?2",
                    (stable, self.vault_id().as_str()),
                )
                .await?
                .next()
                .await?;
            let Some(id) = row.map(|row| row.get::<i64>(0)).transpose()? else {
                continue;
            };
            let Some(identity) = self
                .get_identity(id)
                .await?
                .filter(SavedIdentity::is_imported_ssh_key)
            else {
                continue;
            };
            let (_, current) = self.portable_ssh_record(&identity).await?;
            if current != *previous_key {
                return Err(error(
                    "A locally changed SSH key cannot be removed by an older snapshot.",
                ));
            }
            self.ensure_group_identity_unreferenced(id).await?;
            self.connection
                .execute(
                    "UPDATE hosts SET identity_id = NULL, auth_dependency_unresolved = 1,
                 unresolved_identity_sync_id = NULL, unresolved_identity_name = NULL
                 WHERE identity_id = ?1 AND vault_id = ?2",
                    (id, self.vault_id().as_str()),
                )
                .await?;
            self.connection
                .execute(
                    "DELETE FROM vault_ssh_key_envelopes WHERE identity_id = ?1 AND vault_id = ?2",
                    (id, self.vault_id().as_str()),
                )
                .await?;
            self.connection
                .execute(
                    "DELETE FROM identities WHERE id = ?1 AND vault_id = ?2",
                    (id, self.vault_id().as_str()),
                )
                .await?;
        }
        Ok(())
    }

    pub(super) async fn finish_drive_import(
        &self,
        vault: &shellumi_core::SyncVault,
        pass: &str,
        key: Option<&shellumi_core::VaultKey>,
    ) -> Result<(), StorageError> {
        if let Some(key) = key {
            self.save_drive_cache(vault, pass, key).await?;
            if shellumi_core::sync::drive_schema_has_credentials(vault.schema_version)
                && vault.key_envelope.is_some()
                && vault
                    .cloud_state
                    .as_ref()
                    .and_then(|state| state.publication.as_ref())
                    .is_some_and(|publication| publication.cloud)
            {
                self.connection
                    .execute(
                        "INSERT INTO vault_directories(id, encrypted_data) VALUES (?1, ?2)
                    ON CONFLICT(id) DO UPDATE SET encrypted_data = excluded.encrypted_data",
                        (
                            password_format_id(self.vault_id().as_str()),
                            if vault.schema_version
                                == shellumi_core::sync::VAULT_SSH_KEY_SNAPSHOT_SCHEMA
                            {
                                "v5"
                            } else {
                                "v4"
                            },
                        ),
                    )
                    .await?;
            }
        }
        Ok(())
    }
}
