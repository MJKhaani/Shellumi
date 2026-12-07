//! Encrypted host-only passwords. Team-vault and flat sync payloads do not carry these records.
use crate::{HostStore, SavedHost, StorageError};
use shellumi_core::{SecretString, SshDestination, VaultCipher, VaultKey};

pub const VAULT_HOST_PASSWORD_MARKER: &str = "vault_host_password";

#[derive(Clone, Copy)]
pub enum VaultHostPasswordEdit<'a> {
    Keep,
    Replace(&'a VaultKey, &'a SecretString),
    Remove,
}

pub(crate) fn has_marker(config: Option<&str>) -> bool {
    config
        .and_then(|s| serde_json::from_str::<serde_json::Value>(s).ok())
        .and_then(|v| v.get(VAULT_HOST_PASSWORD_MARKER)?.as_bool())
        .unwrap_or(false)
}

pub(crate) fn binding(
    sync_id: &str,
    destination: &SshDestination,
    protocol: &str,
    config: Option<&str>,
) -> String {
    let config = config.and_then(|value| serde_json::from_str::<serde_json::Value>(value).ok());
    let domain = config
        .as_ref()
        .filter(|_| protocol == "rdp")
        .and_then(|value| value.get("domain"))
        .and_then(|value| value.as_str());
    // Serialize one tuple, not ambiguous concatenation; use the stable host ID.
    let fields = (
        sync_id,
        protocol,
        destination.host(),
        destination.port().get(),
        destination.username(),
        domain,
    );
    format!(
        "host-password:v1:{}",
        serde_json::to_string(&fields).expect("strings and port serialize")
    )
}

impl HostStore {
    pub async fn supports_vault_host_passwords(&self) -> Result<bool, StorageError> {
        // The default vault shares its database with the authoritative Drive
        // consent row; checking and committing can be atomic in one transaction.
        if self.database_key_fingerprint.is_none()
            || self.vault_id().as_str() != crate::LEGACY_LOCAL_VAULT_ID
        {
            return Ok(false);
        }
        let local = self
            .connection
            .query(
                "SELECT 1 FROM vault_contexts WHERE id = ?1 AND server_connection_id IS NULL AND server_vault_id IS NULL AND sync_enabled = 0",
                (self.vault_id().as_str(),),
            )
            .await?
            .next()
            .await?
            .is_some();
        Ok(local)
    }

    pub(crate) async fn apply_vault_host_password_edit(
        &self,
        edit: VaultHostPasswordEdit<'_>,
        host_id: i64,
        host_sync_id: &str,
        destination: &SshDestination,
        protocol: &str,
        config: Option<&str>,
    ) -> Result<(), StorageError> {
        let has_marker = has_marker(config);
        let tag = binding(host_sync_id, destination, protocol, config);
        match edit {
            VaultHostPasswordEdit::Keep => {
                let row = self.connection.query(
                    "SELECT binding FROM vault_host_passwords WHERE host_id = ?1 AND vault_id = ?2",
                    (host_id, self.vault_id().as_str()),
                ).await?.next().await?;
                if row.is_some() != has_marker {
                    return Err(StorageError::Serialization(
                        "Choose whether to replace or remove the vault password.".into(),
                    ));
                }
                if let Some(row) = row {
                    if row.get::<String>(0)? != tag {
                        return Err(StorageError::Serialization(
                            "Replace or remove the saved password before changing the connection target.".into(),
                        ));
                    }
                }
            }
            VaultHostPasswordEdit::Remove => {
                if has_marker {
                    return Err(StorageError::Serialization(
                        "A removed password cannot be marked as saved.".into(),
                    ));
                }
                self.connection
                    .execute(
                        "DELETE FROM vault_host_passwords WHERE host_id = ?1 AND vault_id = ?2",
                        (host_id, self.vault_id().as_str()),
                    )
                    .await?;
            }
            VaultHostPasswordEdit::Replace(key, password) => {
                if !self.supports_vault_host_passwords().await?
                    || !matches!(protocol, "rdp" | "vnc" | "winrm")
                    || password.expose_secret().is_empty()
                    || !self
                        .database_key_fingerprint
                        .as_ref()
                        .is_some_and(|actual| {
                            let proposed =
                                ring::digest::digest(&ring::digest::SHA256, key.expose_bytes());
                            actual.as_ref() == proposed.as_ref()
                        })
                {
                    return Err(StorageError::Serialization(
                        "An unlocked encrypted personal vault and a supported nonempty password are required.".into(),
                    ));
                }
                let envelope = VaultCipher::new(key, self.vault_id())
                    .encrypt_record(&tag, password.expose_secret().as_bytes())?;
                let sealed = serde_json::to_string(&envelope).map_err(|_| {
                    StorageError::Serialization("Could not encode host password.".into())
                })?;
                let changed = self.connection.execute(
                    "INSERT INTO vault_host_passwords (host_id, vault_id, binding, envelope) VALUES (?1,?2,?3,?4)
                     ON CONFLICT(host_id) DO UPDATE SET binding = excluded.binding, envelope = excluded.envelope
                     WHERE vault_host_passwords.vault_id = excluded.vault_id",
                    (host_id, self.vault_id().as_str(), tag.as_str(), sealed.as_str()),
                ).await?;
                if changed != 1 {
                    return Err(StorageError::Serialization(
                        "Host password belongs to a different vault.".into(),
                    ));
                }
                tracing::debug!("Saved encrypted personal-vault host password");
            }
        }
        Ok(())
    }

    pub(crate) async fn has_vault_host_passwords(
        &self,
        vault_id: &str,
    ) -> Result<bool, StorageError> {
        contains_vault_host_passwords(&self.connection, vault_id).await
    }

    pub(crate) async fn ensure_vault_host_password_export_allowed(
        &self,
    ) -> Result<(), StorageError> {
        self.ensure_legacy_ssh_key_format_allowed().await?;
        if self
            .has_vault_host_passwords(self.vault_id().as_str())
            .await?
        {
            return Err(StorageError::Serialization(
                "This backup or synchronization format cannot carry vault-backed host passwords. Keep the original encrypted vault; snapshot export and import are blocked to prevent password loss.".into(),
            ));
        }
        Ok(())
    }

    pub async fn resolve_vault_host_password(
        &self,
        host: &SavedHost,
        key: Option<&VaultKey>,
    ) -> Result<Option<SecretString>, StorageError> {
        if !has_marker(host.protocol_config.as_deref()) {
            return Ok(None);
        }
        let unavailable = || {
            StorageError::Serialization(
            "The vault-backed password is unavailable. Unlock the personal vault or replace the password in Host Settings.".into(),
        )
        };
        if !self.supports_vault_host_passwords().await? || host.identity_id.is_some() {
            return Err(unavailable());
        }
        let key = key.ok_or_else(unavailable)?;
        let row = self
            .connection
            .query(
                "SELECT h.sync_id, p.binding, p.envelope FROM hosts h JOIN vault_host_passwords p
             ON p.host_id = h.id AND p.vault_id = h.vault_id WHERE h.id = ?1 AND h.vault_id = ?2",
                (host.id, self.vault_id().as_str()),
            )
            .await?
            .next()
            .await?
            .ok_or_else(unavailable)?;
        let sync_id: Option<String> = row.get(0)?;
        let stored_binding: String = row.get(1)?;
        let sealed: String = row.get(2)?;
        let sync_id = sync_id.ok_or_else(unavailable)?;
        let tag = binding(
            &sync_id,
            &host.destination,
            &host.protocol,
            host.protocol_config.as_deref(),
        );
        if tag != stored_binding {
            return Err(unavailable());
        }
        let envelope: shellumi_core::sync::EncryptedEnvelope =
            serde_json::from_str(&sealed).map_err(|_| unavailable())?;
        if envelope.format_version != 1
            || envelope.suite != "aes256gcm_dek_v1"
            || envelope.key_epoch != 1
        {
            return Err(unavailable());
        }
        let decoded = VaultCipher::new(key, self.vault_id()).decrypt_record(&tag, &envelope)?;
        let text = std::str::from_utf8(&decoded).map_err(|_| unavailable())?;
        Ok(Some(SecretString::new(text.to_owned())))
    }
}

pub(crate) async fn contains_vault_host_passwords(
    connection: &turso::Connection,
    vault_id: &str,
) -> Result<bool, StorageError> {
    Ok(connection
        .query(
            "SELECT 1 FROM vault_host_passwords WHERE vault_id = ?1 LIMIT 1",
            (vault_id,),
        )
        .await?
        .next()
        .await?
        .is_some())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn legacy_schema_header_cannot_reinterpret_existing_host_passwords() {
        let dir = tempfile::tempdir().unwrap();
        let db = dir.path().join("older-header.db");
        let path = db.to_str().unwrap();
        let key = VaultKey::generate().unwrap();
        let mut store = HostStore::open_with_key(path, Some(&key)).await.unwrap();
        let destination = SshDestination::new("desktop.invalid", "lab", 3389).unwrap();
        let synthetic = SecretString::new("demo only".into());
        store
            .save_host_with_vault_password_and_journal_tx(
                None,
                "desktop",
                &destination,
                None,
                &[],
                None,
                None,
                "rdp",
                Some(r#"{"vault_host_password":true}"#),
                None,
                None,
                None,
                false,
                VaultHostPasswordEdit::Replace(&key, &synthetic),
            )
            .await
            .unwrap();
        store
            .connection
            .execute("PRAGMA user_version = 35", ())
            .await
            .unwrap();
        drop(store);
        let error = HostStore::open_with_key(path, Some(&key))
            .await
            .err()
            .expect("refuse older header");
        assert!(error
            .to_string()
            .contains("Vault password table is not empty"));
    }

    #[tokio::test]
    async fn local_vault_password_is_bound_and_never_enters_flat_sync() {
        let dir = tempfile::tempdir().unwrap();
        let db = dir.path().join("password-test.db");
        let path = db.to_str().unwrap();
        let key = VaultKey::generate().unwrap();
        let new_key = VaultKey::generate().unwrap();
        let password = SecretString::new(" synthetic test password ".into());
        let config = r#"{"vault_host_password":true,"domain":"LAB"}"#;
        let destination = SshDestination::new("target.invalid", "lab", 3389).unwrap();
        let other_destination = SshDestination::new("different.invalid", "lab", 3389).unwrap();
        let store = HostStore::open_with_key(path, Some(&key)).await.unwrap();
        // Older-schema fixtures upgrade in place even if the new table was
        // created empty by newer recovery tooling.
        store
            .connection
            .execute("PRAGMA user_version = 35", ())
            .await
            .unwrap();
        drop(store);
        let mut store = HostStore::open_with_key(path, Some(&key)).await.unwrap();
        assert!(store
            .set_vault_sync_enabled(crate::LEGACY_LOCAL_VAULT_ID, true)
            .await
            .unwrap());
        let disabled = store
            .save_host_with_vault_password_and_journal_tx(
                None,
                "desktop",
                &destination,
                None,
                &[],
                None,
                None,
                "rdp",
                Some(config),
                None,
                None,
                None,
                false,
                VaultHostPasswordEdit::Replace(&key, &password),
            )
            .await;
        assert!(disabled.is_err());
        assert!(store.list().await.unwrap().is_empty());
        assert!(store
            .set_vault_sync_enabled(crate::LEGACY_LOCAL_VAULT_ID, false)
            .await
            .unwrap());
        let (id, _) = store
            .save_host_with_vault_password_and_journal_tx(
                None,
                "desktop",
                &destination,
                None,
                &[],
                None,
                None,
                "rdp",
                Some(config),
                None,
                None,
                None,
                false,
                VaultHostPasswordEdit::Replace(&key, &password),
            )
            .await
            .unwrap();
        drop(store);
        let mut store = HostStore::open_with_key(path, Some(&key)).await.unwrap();
        let host = store.get_host(id).await.unwrap().unwrap();
        assert_eq!(
            store
                .resolve_vault_host_password(&host, Some(&key))
                .await
                .unwrap(),
            Some(password.clone())
        );
        assert!(store
            .resolve_vault_host_password(&host, None)
            .await
            .is_err());
        assert!(store
            .resolve_vault_host_password(&host, Some(&new_key))
            .await
            .is_err());
        let (username, resolved, source) = crate::desktop::resolve_remote_desktop_auth_with_key(
            path,
            id,
            Some(crate::LEGACY_LOCAL_VAULT_ID),
            Some(&key),
        )
        .await
        .unwrap();
        assert_eq!(username.as_deref(), Some("lab"));
        assert_eq!(resolved.as_deref(), Some(password.expose_secret()));
        assert_eq!(source, crate::desktop::ResolvedAuthSource::HostSpecific);
        let row = store
            .connection
            .query(
                "SELECT envelope FROM vault_host_passwords WHERE host_id = ?1",
                (id,),
            )
            .await
            .unwrap()
            .next()
            .await
            .unwrap()
            .unwrap();
        let envelope: String = row.get(0).unwrap();
        assert!(!envelope.contains(password.expose_secret()));
        let changed = store
            .save_host_with_vault_password_and_journal_tx(
                Some(id),
                "desktop",
                &other_destination,
                None,
                &[],
                None,
                None,
                "rdp",
                Some(config),
                None,
                None,
                None,
                false,
                VaultHostPasswordEdit::Keep,
            )
            .await;
        assert!(changed.is_err());
        assert_eq!(
            store.get_host(id).await.unwrap().unwrap().destination,
            destination
        );
        assert!(store
            .set_vault_sync_enabled(crate::LEGACY_LOCAL_VAULT_ID, true)
            .await
            .is_err());
        assert!(!store
            .is_vault_sync_enabled(crate::LEGACY_LOCAL_VAULT_ID)
            .await
            .unwrap());

        let server = shellumi_core::ServerConnectionId::new("fixture-server").unwrap();
        store.register_vault_server(&server).await.unwrap();
        let registry_id = shellumi_core::VaultId::new(crate::LEGACY_LOCAL_VAULT_ID).unwrap();
        let remote = shellumi_core::VaultContext::new(
            registry_id.clone(),
            shellumi_core::VaultLocation::Remote {
                server,
                server_vault_id: shellumi_core::VaultId::new("remote-fixture-vault").unwrap(),
            },
        );
        store
            .connection
            .execute("BEGIN IMMEDIATE", ())
            .await
            .unwrap();
        assert!(store
            .set_vault_sync_enabled(crate::LEGACY_LOCAL_VAULT_ID, true)
            .await
            .unwrap_err()
            .to_string()
            .contains("Google Drive cannot carry"));
        assert!(store
            .register_vault_context("Remote draft", &remote)
            .await
            .unwrap_err()
            .to_string()
            .contains("cannot be linked to a server"));
        assert!(!store.connection.is_autocommit().unwrap());
        store.connection.execute("ROLLBACK", ()).await.unwrap();

        assert!(store
            .register_vault_context("Remote draft", &remote)
            .await
            .is_err());
        assert!(store
            .list_vault_contexts()
            .await
            .unwrap()
            .iter()
            .any(|(_, ctx)| ctx.id() == &registry_id
                && matches!(ctx.location(), shellumi_core::VaultLocation::Local)));
        assert!(store
            .ensure_vault_host_password_export_allowed()
            .await
            .is_err());
        let metadata = crate::PortableProtocolSettings::from_local_json(Some(config))
            .unwrap()
            .to_sanitized_json()
            .unwrap();
        assert!(metadata.contains("local_credentials_required"));
        assert!(!metadata.contains(VAULT_HOST_PASSWORD_MARKER));
        let mut forged_host = host.clone();
        forged_host.protocol_config =
            Some(r#"{"vault_host_password":true,"domain":"OTHER"}"#.into());
        assert!(store
            .resolve_vault_host_password(&forged_host, Some(&key))
            .await
            .is_err());

        store
            .save_host_with_vault_password_and_journal_tx(
                Some(id),
                "desktop",
                &destination,
                None,
                &[],
                None,
                None,
                "rdp",
                Some(r#"{"auth_mode":"ask"}"#),
                None,
                None,
                None,
                false,
                VaultHostPasswordEdit::Remove,
            )
            .await
            .unwrap();
        let removed = store.get_host(id).await.unwrap().unwrap();
        assert!(store
            .resolve_vault_host_password(&removed, Some(&key))
            .await
            .unwrap()
            .is_none());
        store
            .connection
            .execute("BEGIN IMMEDIATE", ())
            .await
            .unwrap();
        let local =
            shellumi_core::VaultContext::new(registry_id, shellumi_core::VaultLocation::Local);
        store
            .register_vault_context("Uncommitted", &local)
            .await
            .unwrap();
        assert!(store
            .set_vault_sync_enabled(crate::LEGACY_LOCAL_VAULT_ID, true)
            .await
            .unwrap());
        assert!(!store.connection.is_autocommit().unwrap());
        store.connection.execute("ROLLBACK", ()).await.unwrap();
        assert!(!store
            .is_vault_sync_enabled(crate::LEGACY_LOCAL_VAULT_ID)
            .await
            .unwrap());
        assert!(!store
            .list_vault_contexts()
            .await
            .unwrap()
            .iter()
            .any(|(name, _)| name == "Uncommitted"));

        assert!(store
            .set_vault_sync_enabled(crate::LEGACY_LOCAL_VAULT_ID, true)
            .await
            .unwrap());
    }
}
