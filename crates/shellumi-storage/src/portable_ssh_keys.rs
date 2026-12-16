//! Schema-37 persistence for explicitly imported, vault-encrypted SSH keys.
use crate::{HostStore, SavedIdentity, StorageError};
use serde::{Deserialize, Serialize};
use shellumi_core::{
    vault_ssh_key::{inspect_portable_ssh_key, open_encrypted_ssh_key, seal_encrypted_ssh_key},
    AuthMethod, EncryptedEnvelope, NewIdentity, VaultCipher, VaultKey,
};
use uuid::Uuid;
use zeroize::Zeroizing;

pub(crate) const DRIVE_FIELD: &str = "vault_ssh_key";
const MARKER: &str = "shellumi-portable-ssh-key-v1";
const MAX_ENVELOPE_JSON: usize = 96 * 1024;

#[derive(Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct PortableSshKeyRecord {
    pub(crate) fingerprint: String,
    envelope: EncryptedEnvelope,
}

pub(crate) enum DriveSshKeyUpdate {
    Unchanged,
    Clear,
    Replace(Box<PortableSshKeyRecord>),
}

impl DriveSshKeyUpdate {
    pub(crate) fn decode(schema: u32, payload: &serde_json::Value) -> Result<Self, StorageError> {
        match payload.get(DRIVE_FIELD) {
            None => Ok(Self::Unchanged),
            Some(_) if schema != shellumi_core::sync::VAULT_SSH_KEY_SNAPSHOT_SCHEMA => {
                Err(rejected())
            }
            Some(serde_json::Value::Null) => Ok(Self::Clear),
            Some(value) => serde_json::from_value(value.clone())
                .map(|record| Self::Replace(Box::new(record)))
                .map_err(|_| rejected()),
        }
    }
}

fn rejected() -> StorageError {
    tracing::warn!("Rejected portable SSH key storage operation");
    StorageError::Serialization("Could not verify or store this portable SSH identity.".into())
}

fn portable_method() -> AuthMethod {
    AuthMethod::PublicKey {
        key_name: MARKER.into(),
    }
}

fn import_unavailable() -> StorageError {
    tracing::warn!("Vault does not support private SSH key import");
    StorageError::Serialization(
        "Vault key storage requires the encrypted Default Personal vault.".into(),
    )
}

pub(crate) fn is_portable_ssh_method(method: &AuthMethod) -> bool {
    matches!(method, AuthMethod::PublicKey { key_name } if key_name == MARKER)
}

pub(crate) fn is_portable_ssh_identity(identity: &SavedIdentity) -> bool {
    is_portable_ssh_method(&identity.auth_method)
}

fn eligible(identity: &SavedIdentity) -> bool {
    is_portable_ssh_identity(identity)
        && identity.key_path.is_none()
        && identity.certificate_path.is_none()
        && identity.password_secret_ref.is_none()
        && identity.passphrase_secret_ref.is_none()
}

fn stable_id(text: &str) -> Result<Uuid, StorageError> {
    let identity = Uuid::parse_str(text).map_err(|_| rejected())?;
    if identity.is_nil() || identity.to_string() != text {
        return Err(rejected());
    }
    Ok(identity)
}

impl HostStore {
    /// Whether the legacy credential-less formats would lose a stored private key.
    pub(crate) async fn ensure_legacy_ssh_key_format_allowed(&self) -> Result<(), StorageError> {
        if contains_portable_ssh_keys(&self.connection, self.vault_id().as_str()).await? {
            tracing::warn!("Blocked a credential-less operation on a vault with imported SSH keys");
            return Err(StorageError::Serialization(
                "This format cannot carry the SSH keys in this vault. Use an encrypted credential backup instead.".into(),
            ));
        }
        Ok(())
    }

    /// Personal Drive sync preserves these envelopes; server vaults do not.
    pub async fn supports_imported_ssh_key_storage(&self) -> Result<bool, StorageError> {
        Ok(self.vault_id().as_str() == crate::LEGACY_LOCAL_VAULT_ID
            && self.supports_vault_host_passwords().await?)
    }

    /// Explicitly import a reviewed OpenSSH software key into a personal vault.
    /// No source path or passphrase is saved. The identity and key commit together.
    pub async fn import_encrypted_ssh_identity(
        &mut self,
        key: &VaultKey,
        name: &str,
        username: &str,
        reviewed_fingerprint: &str,
        armored: &[u8],
    ) -> Result<i64, StorageError> {
        let identity = NewIdentity::new(name, username, AuthMethod::Interactive)
            .map_err(StorageError::InvalidIdentity)?;
        self.create_vault_ssh_identity(key, identity, reviewed_fingerprint, armored)
            .await
    }

    /// Create a vault SSH identity from the regular Inspector, retaining its tags.
    pub async fn create_vault_ssh_identity(
        &mut self,
        key: &VaultKey,
        mut identity: NewIdentity,
        reviewed_fingerprint: &str,
        armored: &[u8],
    ) -> Result<i64, StorageError> {
        self.connection.execute("BEGIN IMMEDIATE", ()).await?;
        let result = async {
            if !self.supports_imported_ssh_key_storage().await? {
                return Err(import_unavailable());
            }
            self.ensure_credential_backup_key(key).await?;
            identity.auth_method = portable_method();
            identity.key_path = None;
            identity.certificate_path = None;
            identity.password_secret_ref = None;
            identity.passphrase_secret_ref = None;
            identity.comment = Some(format!("Local OpenSSH key: {reviewed_fingerprint}"));
            let id = self.insert_identity(&identity).await?;
            let stable = self.portable_key_identity_id(id).await?;
            let envelope = seal_encrypted_ssh_key(
                &VaultCipher::new(key, self.vault_id()),
                stable,
                reviewed_fingerprint,
                armored,
            )
            .map_err(|_| rejected())?;
            self.insert_portable_ssh_record(
                id,
                stable,
                &PortableSshKeyRecord {
                    fingerprint: reviewed_fingerprint.to_owned(),
                    envelope,
                },
            )
            .await?;
            Ok(id)
        }
        .await;
        match result {
            Ok(id) => {
                self.connection.execute("COMMIT", ()).await?;
                tracing::info!("Imported an encrypted portable SSH identity");
                Ok(id)
            }
            Err(error) => {
                self.connection.execute("ROLLBACK", ()).await?;
                Err(error)
            }
        }
    }

    /// Include the existing DEK-bound ciphertext byte-for-byte. Re-sealing
    /// unchanged keys would create spurious changes on every device.
    pub(crate) async fn export_drive_ssh_key(
        &self,
        identity: &SavedIdentity,
        key: &VaultKey,
    ) -> Result<Option<PortableSshKeyRecord>, StorageError> {
        if !identity.is_imported_ssh_key() {
            return Ok(None);
        }
        let (stable, record) = self.portable_ssh_record(identity).await?;
        record.open(&VaultCipher::new(key, self.vault_id()), stable)?;
        Ok(Some(record))
    }

    /// The enclosing Drive import owns the write transaction. The sealed
    /// envelope, metadata, and stable identity must succeed or roll back together.
    pub(crate) async fn import_drive_ssh_key(
        &mut self,
        mut identity: NewIdentity,
        previous: Option<&SavedIdentity>,
        sync_id: Option<&str>,
        update: DriveSshKeyUpdate,
        key: Option<&VaultKey>,
    ) -> Result<(), StorageError> {
        self.ensure_personal_drive_sync_scope().await?;
        let key = key.ok_or_else(rejected)?;
        let sync_id = sync_id.ok_or_else(rejected)?;
        let stable = stable_id(sync_id)?;
        if previous.is_some_and(|prior| {
            !matches!(prior.auth_method, AuthMethod::PublicKey { .. })
                || prior.password_secret_ref.is_some()
                || prior.certificate_path.is_some()
        }) {
            return Err(rejected());
        }
        let record = match update {
            DriveSshKeyUpdate::Replace(record) if is_portable_ssh_method(&identity.auth_method) => {
                record.open(&VaultCipher::new(key, self.vault_id()), stable)?;
                Some(record)
            }
            DriveSshKeyUpdate::Clear
                if previous.is_some_and(SavedIdentity::is_imported_ssh_key)
                    && matches!(&identity.auth_method, AuthMethod::PublicKey { key_name }
                    if key_name != MARKER && !key_name.contains(['/', '\\'])) =>
            {
                None
            }
            // An older device/backup cannot implicitly clear the key or
            // create a no-secret placeholder for a vault-backed identity.
            _ => return Err(rejected()),
        };
        identity.key_path = None;
        identity.passphrase_secret_ref = None;
        let id = if let Some(previous) = previous {
            if self.portable_key_identity_id(previous.id).await? != stable {
                return Err(rejected());
            }
            let method = serde_json::to_string(&identity.auth_method).map_err(|_| rejected())?;
            let tags = crate::validated_tags(&identity.tags)?;
            self.connection
                .execute(
                    "UPDATE identities SET name = ?1, username = ?2, auth_method = ?3,
                 key_path = NULL, passphrase_secret_ref = NULL, tags = ?4, comment = ?5,
                 updated_at = CURRENT_TIMESTAMP WHERE id = ?6 AND vault_id = ?7",
                    (
                        identity.name.as_str(),
                        identity.username.as_str(),
                        method.as_str(),
                        tags.as_str(),
                        identity.comment.as_deref(),
                        previous.id,
                        self.vault_id().as_str(),
                    ),
                )
                .await?;
            self.connection
                .execute(
                    "DELETE FROM vault_ssh_key_envelopes WHERE identity_id = ?1 AND vault_id = ?2",
                    (previous.id, self.vault_id().as_str()),
                )
                .await?;
            previous.id
        } else {
            let id = self.insert_identity(&identity).await?;
            self.connection
                .execute(
                    "UPDATE identities SET sync_id = ?1 WHERE id = ?2 AND vault_id = ?3",
                    (sync_id, id, self.vault_id().as_str()),
                )
                .await?;
            id
        };
        if let Some(record) = record {
            self.insert_portable_ssh_record(id, stable, &record).await?;
        }
        Ok(())
    }

    /// Convert a saved file key in place. Source bytes are read by the desktop
    /// from the expected record's original path; storage checks that record
    /// inside the transaction before changing the key source.
    pub async fn move_file_ssh_identity_to_vault(
        &mut self,
        key: &VaultKey,
        expected: &SavedIdentity,
        armored: &[u8],
    ) -> Result<i64, StorageError> {
        self.connection.execute("BEGIN IMMEDIATE", ()).await?;
        let result = async {
            if !self.supports_imported_ssh_key_storage().await? {
                return Err(import_unavailable());
            }
            self.ensure_credential_backup_key(key).await?;
            let current = self.get_identity(expected.id).await?.ok_or_else(rejected)?;
            if &current != expected || !current.can_link_ssh_key_file() {
                return Err(rejected());
            }
            let fingerprint = inspect_portable_ssh_key(armored)
                .map_err(|e| StorageError::Serialization(e.to_string()))?
                .fingerprint;
            let stable = self.portable_key_identity_id(current.id).await?;
            let envelope = seal_encrypted_ssh_key(
                &VaultCipher::new(key, self.vault_id()),
                stable,
                &fingerprint,
                armored,
            )
            .map_err(|_| rejected())?;
            self.update_ssh_key_location(
                current.id,
                &portable_method(),
                None,
                Some(&format!("Local OpenSSH key: {fingerprint}")),
            )
            .await?;
            self.insert_portable_ssh_record(
                current.id,
                stable,
                &PortableSshKeyRecord {
                    fingerprint,
                    envelope,
                },
            )
            .await?;
            Ok(current.id)
        }
        .await;
        self.finish_ssh_key_move(result).await
    }

    /// Relink to an existing file containing the same key, never write private
    /// bytes to disk. The vault key and all existing links survive a failed move.
    pub async fn move_vault_ssh_identity_to_file(
        &mut self,
        key: &VaultKey,
        expected: &SavedIdentity,
        path: &str,
        candidate: &[u8],
    ) -> Result<i64, StorageError> {
        if !std::path::Path::new(path).is_absolute() || path.chars().any(char::is_control) {
            return Err(rejected());
        }
        self.connection.execute("BEGIN IMMEDIATE", ()).await?;
        let result =
            async {
                self.ensure_credential_backup_key(key).await?;
                let current = self.get_identity(expected.id).await?.ok_or_else(rejected)?;
                if &current != expected {
                    return Err(rejected());
                }
                let (stable, record) = self.portable_ssh_record(&current).await?;
                // Authenticate the envelope before trusting its stored fingerprint.
                record.open(&VaultCipher::new(key, self.vault_id()), stable)?;
                let candidate = inspect_portable_ssh_key(candidate)
                    .map_err(|e| StorageError::Serialization(e.to_string()))?;
                if candidate.fingerprint != record.fingerprint {
                    tracing::warn!("Rejected a different SSH key when moving to file storage");
                    return Err(StorageError::Serialization(
                        "Choose a file containing the same SSH private key.".into(),
                    ));
                }
                self.connection.execute(
                "DELETE FROM vault_ssh_key_envelopes WHERE identity_id = ?1 AND vault_id = ?2",
                (current.id, self.vault_id().as_str()),
            ).await?;
                self.update_ssh_key_location(
                    current.id,
                    &AuthMethod::PublicKey {
                        key_name: current.name,
                    },
                    Some(path),
                    None,
                )
                .await?;
                Ok(current.id)
            }
            .await;
        self.finish_ssh_key_move(result).await
    }

    async fn update_ssh_key_location(
        &self,
        id: i64,
        method: &AuthMethod,
        key_path: Option<&str>,
        comment: Option<&str>,
    ) -> Result<(), StorageError> {
        let auth_json = serde_json::to_string(method).map_err(|_| rejected())?;
        let changed = self
            .connection
            .execute(
                "UPDATE identities SET auth_method = ?1, key_path = ?2,
             passphrase_secret_ref = NULL, password_secret_ref = NULL, certificate_path = NULL,
             comment = COALESCE(comment, ?3), updated_at = CURRENT_TIMESTAMP
             WHERE id = ?4 AND vault_id = ?5",
                (
                    auth_json.as_str(),
                    key_path,
                    comment,
                    id,
                    self.vault_id().as_str(),
                ),
            )
            .await?;
        if changed != 1 {
            return Err(rejected());
        }
        Ok(())
    }

    async fn finish_ssh_key_move(
        &self,
        result: Result<i64, StorageError>,
    ) -> Result<i64, StorageError> {
        match result {
            Ok(id) => {
                self.connection.execute("COMMIT", ()).await?;
                tracing::info!("Changed SSH key storage without replacing the identity");
                Ok(id)
            }
            Err(error) => {
                self.connection.execute("ROLLBACK", ()).await?;
                Err(error)
            }
        }
    }

    async fn portable_key_identity_id(&self, id: i64) -> Result<Uuid, StorageError> {
        let mut rows = self
            .connection
            .query(
                "SELECT sync_id FROM identities WHERE id = ?1 AND vault_id = ?2",
                (id, self.vault_id().as_str()),
            )
            .await?;
        let row = rows.next().await?.ok_or_else(rejected)?;
        stable_id(&row.get::<String>(0)?)
    }

    pub(crate) async fn insert_portable_ssh_record(
        &self,
        id: i64,
        stable: Uuid,
        record: &PortableSshKeyRecord,
    ) -> Result<(), StorageError> {
        let identity = self.get_identity(id).await?.ok_or_else(rejected)?;
        if !eligible(&identity) || self.portable_key_identity_id(id).await? != stable {
            return Err(rejected());
        }
        let envelope = serde_json::to_string(&record.envelope).map_err(|_| rejected())?;
        if envelope.len() > MAX_ENVELOPE_JSON {
            return Err(rejected());
        }
        self.connection.execute(
            "INSERT INTO vault_ssh_key_envelopes (identity_id, vault_id, identity_sync_id, fingerprint, envelope)
             VALUES (?1, ?2, ?3, ?4, ?5)",
            (id, self.vault_id().as_str(), stable.to_string(), record.fingerprint.as_str(), envelope),
        ).await?;
        Ok(())
    }

    pub(crate) async fn portable_ssh_record(
        &self,
        identity: &SavedIdentity,
    ) -> Result<(Uuid, PortableSshKeyRecord), StorageError> {
        if !eligible(identity) {
            return Err(rejected());
        }
        let id = self.portable_key_identity_id(identity.id).await?;
        let mut rows = self.connection.query(
            "SELECT fingerprint, envelope FROM vault_ssh_key_envelopes
             WHERE identity_id = ?1 AND vault_id = ?2 AND identity_sync_id = ?3 AND length(envelope) <= ?4",
            (identity.id, self.vault_id().as_str(), id.to_string(), MAX_ENVELOPE_JSON as i64),
        ).await?;
        let row = rows.next().await?.ok_or_else(rejected)?;
        let fingerprint = row.get::<String>(0)?;
        let envelope = serde_json::from_str(&row.get::<String>(1)?).map_err(|_| rejected())?;
        Ok((
            id,
            PortableSshKeyRecord {
                fingerprint,
                envelope,
            },
        ))
    }

    /// Return the original OpenSSH representation in zeroizing memory.
    /// The caller must enforce connection scope, use owner-private temporary
    /// custody only for encrypted copies, and never capture passphrases in recordings.
    pub async fn read_encrypted_ssh_identity(
        &self,
        key: &VaultKey,
        id: i64,
    ) -> Result<Zeroizing<Vec<u8>>, StorageError> {
        self.ensure_credential_backup_key(key).await?;
        let identity = self.get_identity(id).await?.ok_or_else(rejected)?;
        let (bound_id, record) = self.portable_ssh_record(&identity).await?;
        record.open(&VaultCipher::new(key, self.vault_id()), bound_id)
    }
}

pub(crate) async fn contains_portable_ssh_keys(
    connection: &turso::Connection,
    vault_id: &str,
) -> Result<bool, StorageError> {
    Ok(connection
        .query(
            "SELECT 1 FROM vault_ssh_key_envelopes WHERE vault_id = ?1 LIMIT 1",
            (vault_id,),
        )
        .await?
        .next()
        .await?
        .is_some())
}

impl PortableSshKeyRecord {
    pub(crate) fn open(
        &self,
        cipher: &VaultCipher<'_>,
        identity: Uuid,
    ) -> Result<Zeroizing<Vec<u8>>, StorageError> {
        open_encrypted_ssh_key(cipher, identity, &self.fingerprint, &self.envelope)
            .map_err(|_| rejected())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use shellumi_core::sync::{VAULT_PASSWORD_SNAPSHOT_SCHEMA, VAULT_SSH_KEY_SNAPSHOT_SCHEMA};

    #[test]
    fn legacy_drive_payload_cannot_clear_or_inject_an_ssh_key() {
        let absent = serde_json::json!({});
        let clear = serde_json::json!({"vault_ssh_key": null});
        assert!(matches!(
            DriveSshKeyUpdate::decode(VAULT_PASSWORD_SNAPSHOT_SCHEMA, &absent).unwrap(),
            DriveSshKeyUpdate::Unchanged
        ));
        assert!(DriveSshKeyUpdate::decode(VAULT_PASSWORD_SNAPSHOT_SCHEMA, &clear).is_err());
        assert!(matches!(
            DriveSshKeyUpdate::decode(VAULT_SSH_KEY_SNAPSHOT_SCHEMA, &clear).unwrap(),
            DriveSshKeyUpdate::Clear
        ));
        assert!(DriveSshKeyUpdate::decode(
            VAULT_SSH_KEY_SNAPSHOT_SCHEMA,
            &serde_json::json!({"vault_ssh_key": {"fingerprint": "invalid"}}),
        )
        .is_err());
    }
}
