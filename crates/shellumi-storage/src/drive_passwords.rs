//! Vault-password payloads for authenticated Drive revisions. Password
//! envelopes are copied unchanged on each device so an unchanged password
//! doesn't create a spurious record conflict on every sync.
use crate::{host_password, HostStore, SavedHost, SavedIdentity, StorageError};
use serde_json::Value;
use shellumi_core::{AuthMethod, EncryptedEnvelope, VaultKey};

pub(crate) const FIELD: &str = "vault_password";

pub(crate) enum PasswordUpdate {
    Unchanged,
    Clear,
    Replace(Box<EncryptedEnvelope>),
}

fn reject(message: &'static str) -> StorageError {
    tracing::warn!(reason = message, "Rejected Drive password record");
    StorageError::Serialization(message.into())
}

impl PasswordUpdate {
    pub(crate) fn decode(schema: u32, payload: &Value) -> Result<Self, StorageError> {
        match payload.get(FIELD) {
            None => Ok(Self::Unchanged), // An earlier client cannot request clearing a password.
            Some(_) if schema != shellumi_core::sync::VAULT_PASSWORD_SNAPSHOT_SCHEMA => Err(
                reject("Password records require a supported authenticated snapshot version."),
            ),
            Some(Value::Null) => Ok(Self::Clear),
            Some(envelope) => serde_json::from_value::<EncryptedEnvelope>(envelope.clone())
                .map(|value| Self::Replace(Box::new(value)))
                .map_err(|_| reject("Invalid vault password record in cloud snapshot.")),
        }
    }
}

impl HostStore {
    pub(crate) fn verify_drive_password_key(&self, key: &VaultKey) -> Result<(), StorageError> {
        let proposed = ring::digest::digest(&ring::digest::SHA256, key.expose_bytes());
        if !self
            .database_key_fingerprint
            .as_ref()
            .is_some_and(|actual| actual.as_ref() == proposed.as_ref())
        {
            return Err(reject(
                "The authenticated snapshot must use the original encrypted personal vault key.",
            ));
        }
        Ok(())
    }

    pub async fn ensure_personal_drive_sync_scope(&self) -> Result<(), StorageError> {
        if !self.supports_vault_host_passwords().await? {
            return Err(reject(
                "Encrypted personal vault storage is required for Drive synchronization.",
            ));
        }
        Ok(())
    }

    pub(crate) async fn export_drive_host_password(
        &self,
        host: &SavedHost,
        sync_id: Option<&str>,
        key: &VaultKey,
    ) -> Result<Option<EncryptedEnvelope>, StorageError> {
        if !host_password::has_marker(host.protocol_config.as_deref()) {
            return Ok(None);
        }
        if host.identity_id.is_some()
            || host.auth_dependency_unresolved
            || !matches!(
                host.protocol.as_str(),
                "ssh" | "mosh" | "rdp" | "vnc" | "winrm"
            )
        {
            return Err(reject("The host cannot share a direct vault password."));
        }
        let tag = host_password::binding(
            sync_id.ok_or_else(|| reject("The saved host is missing its portable ID."))?,
            &host.destination,
            &host.protocol,
            host.protocol_config.as_deref(),
        );
        let row = self.connection.query(
            "SELECT envelope FROM vault_host_passwords WHERE host_id = ?1 AND vault_id = ?2 AND binding = ?3",
            (host.id, self.vault_id().as_str(), tag.as_str()),
        ).await?.next().await?.ok_or_else(|| reject("The saved host password does not match the connection."))?;
        read_ciphertext(key, self.vault_id(), &tag, &row.get::<String>(0)?).map(Some)
    }

    pub(crate) async fn export_drive_identity_password(
        &self,
        identity: &SavedIdentity,
        sync_id: Option<&str>,
        key: &VaultKey,
    ) -> Result<Option<EncryptedEnvelope>, StorageError> {
        if identity.password_secret_ref.as_deref() != Some(crate::VAULT_IDENTITY_PASSWORD_MARKER) {
            return Ok(None);
        }
        if identity.auth_method != AuthMethod::Password {
            return Err(reject(
                "Only password identities carry a cloud password envelope.",
            ));
        }
        let tag = crate::identity_password_migration::active_binding(
            sync_id.ok_or_else(|| reject("The saved identity is missing its portable ID."))?,
            &identity.username,
        );
        let row = self
            .connection
            .query(
                "SELECT envelope FROM vault_identity_passwords
             WHERE identity_id = ?1 AND vault_id = ?2 AND binding = ?3",
                (identity.id, self.vault_id().as_str(), tag.as_str()),
            )
            .await?
            .next()
            .await?
            .ok_or_else(|| reject("The saved identity password does not match the login."))?;
        read_ciphertext(key, self.vault_id(), &tag, &row.get::<String>(0)?).map(Some)
    }

    pub(crate) async fn install_drive_host_password(
        &self,
        host_id: i64,
        sync_id: &str,
        updated_config: Option<&str>,
        key: &VaultKey,
        envelope: &EncryptedEnvelope,
    ) -> Result<(), StorageError> {
        let host = self
            .get_host(host_id)
            .await?
            .ok_or_else(|| reject("The receiving host no longer exists."))?;
        if host.identity_id.is_some()
            || host.auth_dependency_unresolved
            || !matches!(
                host.protocol.as_str(),
                "ssh" | "mosh" | "rdp" | "vnc" | "winrm"
            )
        {
            return Err(reject(
                "The receiving host cannot use this direct password.",
            ));
        }
        let tag =
            host_password::binding(sync_id, &host.destination, &host.protocol, updated_config);
        let sealed = checked_envelope(key, self.vault_id(), &tag, envelope)?;
        let changed = self.connection.execute(
            "INSERT INTO vault_host_passwords (host_id, vault_id, binding, envelope) VALUES (?1, ?2, ?3, ?4)
             ON CONFLICT(host_id) DO UPDATE SET binding = excluded.binding, envelope = excluded.envelope
             WHERE vault_host_passwords.vault_id = excluded.vault_id",
            (host_id, self.vault_id().as_str(), tag.as_str(), sealed.as_str()),
        ).await?;
        if changed != 1 {
            return Err(reject("The host password belongs to another vault."));
        }
        Ok(())
    }

    pub(crate) async fn install_drive_identity_password(
        &self,
        id: i64,
        sync_id: &str,
        key: &VaultKey,
        envelope: &EncryptedEnvelope,
    ) -> Result<(), StorageError> {
        let identity = self
            .get_identity(id)
            .await?
            .ok_or(StorageError::InvalidIdentityReference)?;
        if identity.auth_method != AuthMethod::Password {
            return Err(reject("The receiving identity does not use a password."));
        }
        let tag = crate::identity_password_migration::active_binding(sync_id, &identity.username);
        let sealed = checked_envelope(key, self.vault_id(), &tag, envelope)?;
        let retired = identity
            .password_secret_ref
            .as_deref()
            .filter(|reference| reference.starts_with("keychain://"));
        let changed = self.connection.execute(
            "INSERT INTO vault_identity_passwords (identity_id, vault_id, binding, envelope, retired_os_ref)
             VALUES (?1, ?2, ?3, ?4, ?5)
             ON CONFLICT(identity_id) DO UPDATE SET binding = excluded.binding, envelope = excluded.envelope,
             retired_os_ref = COALESCE(vault_identity_passwords.retired_os_ref, excluded.retired_os_ref)
             WHERE vault_identity_passwords.vault_id = excluded.vault_id",
            (id, self.vault_id().as_str(), tag.as_str(), sealed.as_str(), retired),
        ).await?;
        if changed != 1 {
            return Err(reject("The identity password belongs to another vault."));
        }
        self.connection
            .execute(
                "UPDATE identities SET password_secret_ref = ?1 WHERE id = ?2 AND vault_id = ?3",
                (
                    crate::VAULT_IDENTITY_PASSWORD_MARKER,
                    id,
                    self.vault_id().as_str(),
                ),
            )
            .await?;
        Ok(())
    }
}

fn read_ciphertext(
    key: &VaultKey,
    vault: &shellumi_core::VaultId,
    tag: &str,
    raw: &str,
) -> Result<EncryptedEnvelope, StorageError> {
    let envelope = serde_json::from_str::<EncryptedEnvelope>(raw)
        .map_err(|_| reject("Invalid saved cloud password envelope."))?;
    let _ = crate::identity_password_migration::open_verified(vault, key, tag, raw)?;
    Ok(envelope)
}

fn checked_envelope(
    key: &VaultKey,
    vault: &shellumi_core::VaultId,
    tag: &str,
    envelope: &EncryptedEnvelope,
) -> Result<String, StorageError> {
    let serialized = serde_json::to_string(envelope)
        .map_err(|_| reject("Could not encode cloud password envelope."))?;
    let _ = crate::identity_password_migration::open_verified(vault, key, tag, &serialized)?;
    Ok(serialized)
}

#[cfg(test)]
mod tests {
    use super::*;
    use shellumi_core::{NewIdentity, SecretString, SshDestination, SyncEntityType};

    #[test]
    fn legacy_payload_cannot_clear_or_inject_a_vault_password() {
        assert!(matches!(
            PasswordUpdate::decode(2, &serde_json::json!({})).unwrap(),
            PasswordUpdate::Unchanged
        ));
        assert!(PasswordUpdate::decode(2, &serde_json::json!({"vault_password": null})).is_err());
        assert!(matches!(
            PasswordUpdate::decode(
                shellumi_core::sync::VAULT_PASSWORD_SNAPSHOT_SCHEMA,
                &serde_json::json!({"vault_password": null})
            )
            .unwrap(),
            PasswordUpdate::Clear
        ));
    }

    #[tokio::test]
    async fn automatic_drive_revision_keeps_password_writes_available_and_fences_older_snapshots() {
        let key = VaultKey::generate().unwrap();
        let pass = hex::encode(key.expose_bytes());
        let mut target = HostStore::open_with_key(":memory:", Some(&key))
            .await
            .unwrap();
        target
            .set_vault_sync_enabled(crate::LEGACY_LOCAL_VAULT_ID, true)
            .await
            .unwrap();
        assert!(target.supports_vault_host_passwords().await.unwrap());
        let source = HostStore::open_with_key(":memory:", Some(&key))
            .await
            .unwrap();
        let legacy = source
            .export_vault_with_iterations(&pass, "old-client", 100)
            .await
            .unwrap();
        let mut snapshot = source
            .export_vault_inner(&pass, "new-client", 100, Some(&key))
            .await
            .unwrap();
        snapshot.key_envelope = Some(
            key.wrap_with_password(source.vault_id(), "Synthetic+Vault84")
                .unwrap(),
        );
        snapshot.prepare_cloud_revision(&key).unwrap();
        snapshot.sign_local_snapshot(&key, vec![]).unwrap();
        target.import_vault(&pass, &snapshot).await.unwrap();
        assert!(!target.drive_password_format_accepted().await.unwrap());
        snapshot.sign_publication(&key, vec![]).unwrap();
        target.import_vault(&pass, &snapshot).await.unwrap();
        assert!(target.supports_vault_host_passwords().await.unwrap());
        assert!(target.import_vault(&pass, &legacy).await.is_err());
        let identity = NewIdentity::new("Office login", "operator", AuthMethod::Password).unwrap();
        let secret = SecretString::new("synthetic-login-only".into());
        let id = target
            .save_password_identity_in_vault(None, &identity, &key, Some(&secret))
            .await
            .unwrap();
        assert_eq!(
            target
                .resolve_active_identity_password(id, "operator", Some(&key))
                .await
                .unwrap(),
            secret
        );
    }

    #[tokio::test]
    async fn scheduled_drive_import_preserves_edits_made_during_transfer() {
        let key = VaultKey::generate().unwrap();
        let pass = hex::encode(key.expose_bytes());
        let mut store = HostStore::open_with_key(":memory:", Some(&key))
            .await
            .unwrap();
        let baseline = store
            .export_vault_with_passwords(&pass, "fixture", &key)
            .await
            .unwrap();
        let mut incoming = baseline.clone();
        incoming.sign_publication(&key, vec![]).unwrap();
        let group =
            shellumi_core::HostGroup::new("Edited during transfer", None, None, &[]).unwrap();
        store.add_group(&group).await.unwrap();
        let result = store
            .apply_automatic_drive_snapshot(&pass, "fixture", &key, &baseline, &incoming, || Ok(()))
            .await;
        assert!(result
            .unwrap_err()
            .to_string()
            .contains("Local vault changed"));
        assert!(store
            .get_group("Edited during transfer")
            .await
            .unwrap()
            .is_some());
        assert!(store.connection.is_autocommit().unwrap());
    }

    #[tokio::test]
    async fn secondary_personal_vault_passwords_restore_without_the_default_vault() {
        let key = VaultKey::generate().unwrap();
        let pass = hex::encode(key.expose_bytes());
        let scope = shellumi_core::VaultId::new("local-lab").unwrap();
        let mut source = HostStore::open_with_key(":memory:", Some(&key))
            .await
            .unwrap();
        source.set_vault_id(scope.clone());
        let identity = NewIdentity::new("Lab account", "operator", AuthMethod::Password).unwrap();
        let secret = SecretString::new("synthetic-secondary-secret".into());
        let account = source
            .save_password_identity_in_vault(None, &identity, &key, Some(&secret))
            .await
            .unwrap();
        let parent = shellumi_core::HostGroup::new("Parent", None, None, &[])
            .unwrap()
            .with_windows_identity_id(Some(account));
        let child = shellumi_core::HostGroup::new("Child", None, None, &[])
            .unwrap()
            .with_parent_group(Some("Parent".into()));
        source.add_group(&parent).await.unwrap();
        source.add_group(&child).await.unwrap();
        source
            .save_vault_recovery_envelope(
                scope.as_str(),
                &serde_json::to_string(
                    &key.wrap_with_password(&scope, "Synthetic+Vault84").unwrap(),
                )
                .unwrap(),
            )
            .await
            .unwrap();
        let mut snapshot = source
            .export_vault_inner(&pass, "test-a", 100, Some(&key))
            .await
            .unwrap();
        assert!(snapshot.encrypted_directory.is_none());
        snapshot.sign_publication(&key, vec![]).unwrap();
        let mut target = HostStore::open_with_key(":memory:", Some(&key))
            .await
            .unwrap();
        assert!(target.import_vault(&pass, &snapshot).await.is_err());
        target.set_vault_id(scope);
        target
            .create_identity(&NewIdentity::new("Unrelated", "other", AuthMethod::Agent).unwrap())
            .await
            .unwrap();
        target.import_vault(&pass, &snapshot).await.unwrap();
        let child = target.get_group("Child").await.unwrap().unwrap();
        assert_eq!(child.parent_group.as_deref(), Some("Parent"));
        let inherited = target.effective_group("Child").await.unwrap().unwrap();
        let loaded = target
            .get_identity_by_name("Lab account")
            .await
            .unwrap()
            .unwrap();
        assert_ne!(loaded.id, account);
        assert_eq!(inherited.windows_identity_id, Some(loaded.id));
        assert_eq!(
            target
                .resolve_active_identity_password(loaded.id, "operator", Some(&key))
                .await
                .unwrap(),
            secret
        );
    }

    #[tokio::test]
    async fn password_snapshot_reuses_ciphertext_and_rejects_moved_identity_secrets() {
        let key = VaultKey::generate().unwrap();
        let pass = hex::encode(key.expose_bytes());
        let mut source = HostStore::open_with_key(":memory:", Some(&key))
            .await
            .unwrap();
        let fixture = SecretString::new("synthetic-only Drive login".into());
        let ident = NewIdentity::new("Operator account", "operator", AuthMethod::Password).unwrap();
        let identity_id = source
            .save_password_identity_in_vault(None, &ident, &key, Some(&fixture))
            .await
            .unwrap();
        let dest = SshDestination::new("fixture.invalid", "operator", 22).unwrap();
        let direct_id = source
            .save_host_with_vault_password_and_journal_tx(
                None,
                "SSH fixture",
                &dest,
                None,
                &[],
                None,
                None,
                "ssh",
                Some(r#"{"vault_host_password":true}"#),
                None,
                None,
                None,
                false,
                crate::VaultHostPasswordEdit::Replace(&key, &fixture),
            )
            .await
            .unwrap()
            .0;
        assert!(source
            .export_vault_with_iterations(&pass, "test-a", 100)
            .await
            .is_err());
        let first = source
            .export_vault_inner(&pass, "test-a", 100, Some(&key))
            .await
            .unwrap();
        let next = source
            .export_vault_inner(&pass, "test-a", 100, Some(&key))
            .await
            .unwrap();
        assert_eq!(
            first.schema_version,
            shellumi_core::sync::VAULT_PASSWORD_SNAPSHOT_SCHEMA
        );
        let record = |snapshot: &shellumi_core::SyncVault, kind| {
            let envelope = snapshot
                .records
                .iter()
                .find(|r| r.entity_type == kind)
                .unwrap()
                .envelope
                .as_ref()
                .unwrap();
            let raw = shellumi_core::decrypt_entity::<Value>(&pass, envelope).unwrap();
            assert!(!raw.to_string().contains(fixture.expose_secret()));
            raw[FIELD].clone()
        };
        assert_eq!(
            record(&first, SyncEntityType::Host),
            record(&next, SyncEntityType::Host)
        );
        assert_eq!(
            record(&first, SyncEntityType::Identity),
            record(&next, SyncEntityType::Identity)
        );
        let mut target = HostStore::open_with_key(":memory:", Some(&key))
            .await
            .unwrap();
        target.import_vault(&pass, &first).await.unwrap();
        assert!(
            !target.drive_password_format_accepted().await.unwrap(),
            "local import does not enable Drive passwords"
        );
        let target_identity = target
            .get_identity_by_name("Operator account")
            .await
            .unwrap()
            .unwrap();
        assert_eq!(
            target
                .resolve_active_identity_password(target_identity.id, "operator", Some(&key))
                .await
                .unwrap(),
            fixture
        );
        let target_host = target
            .list()
            .await
            .unwrap()
            .into_iter()
            .find(|h| h.name == "SSH fixture")
            .unwrap();
        assert_eq!(
            target
                .resolve_vault_host_password(&target_host, Some(&key))
                .await
                .unwrap(),
            Some(fixture.clone())
        );
        let copied = target
            .export_vault_inner(&pass, "test-b", 100, Some(&key))
            .await
            .unwrap();
        assert_eq!(
            record(&first, SyncEntityType::Host),
            record(&copied, SyncEntityType::Host)
        );
        assert_eq!(
            record(&first, SyncEntityType::Identity),
            record(&copied, SyncEntityType::Identity)
        );
        let mut remapped = first.clone();
        let record = remapped
            .records
            .iter_mut()
            .find(|record| record.entity_type == SyncEntityType::Identity)
            .unwrap();
        let mut payload =
            shellumi_core::decrypt_entity::<Value>(&pass, record.envelope.as_ref().unwrap())
                .unwrap();
        payload["username"] = "another-login".into();
        record.envelope = Some(
            shellumi_core::encrypt_entity_with_iterations(
                &pass,
                "identity",
                &record.object_id,
                &payload,
                100,
            )
            .unwrap(),
        );
        remapped.sign_local_snapshot(&key, vec![]).unwrap();
        assert!(target.import_vault(&pass, &remapped).await.is_err());
        assert_eq!(
            target
                .resolve_active_identity_password(target_identity.id, "operator", Some(&key))
                .await
                .unwrap(),
            fixture
        );
        assert!(source.get_host(direct_id).await.unwrap().is_some());
        assert!(source.get_identity(identity_id).await.unwrap().is_some());
    }
}
