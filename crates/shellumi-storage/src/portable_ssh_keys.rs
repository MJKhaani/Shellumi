//! Schema-37 persistence for explicitly imported, still-encrypted SSH keys.
use crate::{HostStore, SavedIdentity, StorageError};
use serde::{Deserialize, Serialize};
use shellumi_core::{
    vault_ssh_key::{open_encrypted_ssh_key, seal_encrypted_ssh_key},
    AuthMethod, EncryptedEnvelope, NewIdentity, VaultCipher, VaultKey,
};
use uuid::Uuid;
use zeroize::Zeroizing;

const MARKER: &str = "shellumi-portable-ssh-key-v1";
const MAX_ENVELOPE_JSON: usize = 96 * 1024;

#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct PortableSshKeyRecord {
    pub(crate) fingerprint: String,
    envelope: EncryptedEnvelope,
}

fn rejected() -> StorageError {
    tracing::warn!("Rejected portable SSH key storage operation");
    StorageError::Serialization("Could not verify or store this portable SSH identity.".into())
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

    /// Imported private-key envelopes still lack a normal Drive transport.
    pub async fn supports_imported_ssh_key_storage(&self) -> Result<bool, StorageError> {
        Ok(self.vault_id().as_str() == crate::LEGACY_LOCAL_VAULT_ID
            && self.supports_vault_host_passwords().await?
            && !self.is_vault_sync_enabled(self.vault_id().as_str()).await?)
    }

    /// Explicitly import a reviewed, passphrase-encrypted key into a personal vault.
    /// No source path or passphrase is saved. The identity and key commit together.
    pub async fn import_encrypted_ssh_identity(
        &mut self,
        key: &VaultKey,
        name: &str,
        username: &str,
        reviewed_fingerprint: &str,
        armored: &[u8],
    ) -> Result<i64, StorageError> {
        self.connection.execute("BEGIN IMMEDIATE", ()).await?;
        let result = async {
            if !self.supports_imported_ssh_key_storage().await? {
                return Err(rejected());
            }
            self.ensure_credential_backup_key(key).await?;
            let mut identity = NewIdentity::new(
                name,
                username,
                AuthMethod::PublicKey {
                    key_name: MARKER.into(),
                },
            )
            .map_err(StorageError::InvalidIdentity)?;
            // Public metadata only. Local discovery uses this to avoid offering the
            // original file again after import or restore on another computer.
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

    /// Return the original still-passphrase-encrypted OpenSSH representation.
    /// The caller must enforce connection scope, use owner-private temporary
    /// custody if materialized, and never capture the passphrase in recordings.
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
