//! Stage reusable password identities inside their encrypted vault before cutover.
//! Staging never changes inventory, existing password resolution, or OS credentials.

use crate::{HostStore, StorageError};
use shellumi_core::{
    AuthMethod, CredentialStore, EncryptedEnvelope, SecretString, VaultCipher,
    VaultCredentialStore, VaultId, VaultKey,
};
use turso::{transaction::TransactionBehavior, Connection};

/// Internal marker, not a dereferenceable Keychain account or portable wire value.
pub const VAULT_IDENTITY_PASSWORD_MARKER: &str = "vault://identity-password";

const MAX_PASSWORD_BYTES: usize = 4096;
const MAX_ENVELOPE_BYTES: usize = 12 * 1024;

pub(crate) struct Source {
    pub(crate) sync_id: String,
    pub(crate) username: String,
    pub(crate) reference: String,
}

impl Source {
    fn binding(&self) -> String {
        // Bind to the exact legacy reference as well as the stable identity ID
        // and account. An intervening editor save invalidates the staged copy.
        let source_id = base64::Engine::encode(
            &base64::engine::general_purpose::STANDARD_NO_PAD,
            ring::digest::digest(&ring::digest::SHA256, self.reference.as_bytes()),
        );
        format!(
            "staged-identity-password:v1:{}",
            serde_json::to_string(&(&self.sync_id, &self.username, source_id))
                .expect("password migration binding contains only strings")
        )
    }
}

fn rejected(message: &'static str) -> StorageError {
    tracing::warn!(
        reason = message,
        "Rejected a vault identity password operation"
    );
    StorageError::Serialization(message.into())
}

fn valid(value: &str) -> bool {
    !value.is_empty() && value.len() <= MAX_PASSWORD_BYTES && !value.contains('\0')
}

async fn source(
    connection: &Connection,
    vault: &VaultId,
    identity_id: i64,
) -> Result<Option<Source>, StorageError> {
    let row = connection
        .query(
            "SELECT sync_id, username, password_secret_ref, auth_method
             FROM identities WHERE id = ?1 AND vault_id = ?2",
            (identity_id, vault.as_str()),
        )
        .await?
        .next()
        .await?;
    let row = row.ok_or(StorageError::InvalidIdentityReference)?;
    let auth_method = serde_json::from_str::<AuthMethod>(&row.get::<String>(3)?)
        .map_err(|_| rejected("The saved authentication method is invalid."))?;
    Ok(match (auth_method, row.get::<Option<String>>(2)?) {
        (AuthMethod::Password, Some(reference)) => Some(Source {
            sync_id: row
                .get::<Option<String>>(0)?
                .ok_or_else(|| rejected("The identity is missing its stable vault ID."))?,
            username: row.get(1)?,
            reference,
        }),
        _ => None,
    })
}

async fn read_staged(
    connection: &Connection,
    vault: &VaultId,
    key: &VaultKey,
    identity_id: i64,
    binding: &str,
) -> Result<Option<SecretString>, StorageError> {
    let row = connection
        .query(
            "SELECT envelope FROM vault_staged_identity_passwords
             WHERE identity_id = ?1 AND vault_id = ?2 AND binding = ?3",
            (identity_id, vault.as_str(), binding),
        )
        .await?
        .next()
        .await?;
    let Some(row) = row else {
        return Ok(None);
    };
    open_verified(vault, key, binding, &row.get::<String>(0)?).map(Some)
}

pub(crate) fn open_verified(
    vault: &VaultId,
    key: &VaultKey,
    binding: &str,
    stored: &str,
) -> Result<SecretString, StorageError> {
    let malformed = || rejected("The encrypted identity password cannot be verified.");
    if stored.len() > MAX_ENVELOPE_BYTES {
        return Err(malformed());
    }
    let envelope = serde_json::from_str::<EncryptedEnvelope>(stored).map_err(|_| malformed())?;
    if envelope.format_version != 1
        || envelope.suite != "aes256gcm_dek_v1"
        || envelope.key_epoch != 1
        || !envelope.salt.is_empty()
        || envelope.kdf_iterations != 0
        || envelope.argon2_m_cost.is_some()
        || envelope.argon2_t_cost.is_some()
        || envelope.argon2_p_cost.is_some()
    {
        return Err(malformed());
    }
    let plaintext = VaultCipher::new(key, vault)
        .decrypt_record(binding, &envelope)
        .map_err(|_| malformed())?;
    let value = std::str::from_utf8(&plaintext).map_err(|_| malformed())?;
    if !valid(value) {
        return Err(malformed());
    }
    Ok(SecretString::new(value.to_owned()))
}

pub(crate) fn active_binding(sync_id: &str, username: &str) -> String {
    format!(
        "vault-identity-password:v1:{}",
        serde_json::to_string(&(sync_id, username))
            .expect("identity binding contains only strings")
    )
}

async fn read_active(
    connection: &Connection,
    vault: &VaultId,
    key: &VaultKey,
    id: i64,
    binding: &str,
) -> Result<SecretString, StorageError> {
    let row = connection
        .query(
            "SELECT envelope FROM vault_identity_passwords
             WHERE identity_id = ?1 AND vault_id = ?2 AND binding = ?3",
            (id, vault.as_str(), binding),
        )
        .await?
        .next()
        .await?
        .ok_or_else(|| {
            rejected("The vault identity password is missing or no longer matches the login.")
        })?;
    open_verified(vault, key, binding, &row.get::<String>(0)?)
}

pub(crate) async fn install_active(
    connection: &Connection,
    vault: &VaultId,
    key: &VaultKey,
    id: i64,
    identity: &Source,
    password: &SecretString,
) -> Result<(), StorageError> {
    let binding = active_binding(&identity.sync_id, &identity.username);
    let envelope = VaultCipher::new(key, vault)
        .encrypt_record(&binding, password.expose_secret().as_bytes())?;
    let sealed = serde_json::to_string(&envelope)
        .map_err(|_| rejected("Could not encode the vault identity password."))?;
    let changed = connection
        .execute(
            "INSERT INTO vault_identity_passwords
             (identity_id, vault_id, binding, envelope, retired_os_ref)
             VALUES (?1, ?2, ?3, ?4, ?5)",
            (
                id,
                vault.as_str(),
                binding.as_str(),
                sealed.as_str(),
                (!identity.reference.is_empty()).then_some(identity.reference.as_str()),
            ),
        )
        .await?;
    if changed != 1 || read_active(connection, vault, key, id, &binding).await? != *password {
        return Err(rejected(
            "The active identity password failed its readback check.",
        ));
    }
    Ok(())
}

pub(crate) async fn contains_active_identity_passwords(
    connection: &Connection,
    vault: &str,
) -> Result<bool, StorageError> {
    Ok(connection
        .query(
            "SELECT 1 FROM vault_identity_passwords WHERE vault_id = ?1 LIMIT 1",
            (vault,),
        )
        .await?
        .next()
        .await?
        .is_some())
}

impl HostStore {
    pub(crate) fn matches_identity_vault_key(&self, key: &VaultKey) -> bool {
        let proposed = ring::digest::digest(&ring::digest::SHA256, key.expose_bytes());
        self.database_key_fingerprint
            .as_ref()
            .is_some_and(|actual| actual.as_ref() == proposed.as_ref())
    }

    /// Resolve the exact account selected by the caller. Never read the OS
    /// credential store for a vault marker, even if the envelope is missing.
    pub async fn resolve_active_identity_password(
        &self,
        identity_id: i64,
        selected_username: &str,
        key: Option<&VaultKey>,
    ) -> Result<SecretString, StorageError> {
        let key = key
            .filter(|key| self.matches_identity_vault_key(key))
            .ok_or_else(|| rejected("Unlock the owning encrypted vault to use this identity."))?;
        let vault = self.vault_id();
        let identity = source(&self.connection, vault, identity_id)
            .await?
            .filter(|row| {
                row.reference == VAULT_IDENTITY_PASSWORD_MARKER && row.username == selected_username
            })
            .ok_or_else(|| {
                rejected("The selected vault identity changed before authentication.")
            })?;
        read_active(
            &self.connection,
            vault,
            key,
            identity_id,
            &active_binding(&identity.sync_id, &identity.username),
        )
        .await
    }

    /// Install a verified backup credential in the caller's restore transaction.
    /// The backup metadata has no old Keychain reference to preserve.
    pub(crate) async fn restore_active_identity_password(
        &self,
        identity_id: i64,
        sync_id: &str,
        key: &VaultKey,
        password: &SecretString,
    ) -> Result<(), StorageError> {
        if self.connection.is_autocommit()?
            || !self.matches_identity_vault_key(key)
            || !valid(password.expose_secret())
        {
            return Err(rejected(
                "An unlocked credential restore transaction is required.",
            ));
        }
        let vault = self.vault_id();
        let restored = self
            .get_identity(identity_id)
            .await?
            .filter(|row| {
                row.auth_method == AuthMethod::Password && row.password_secret_ref.is_none()
            })
            .ok_or_else(|| {
                rejected("The restored identity already has an authentication reference.")
            })?;
        let expected_sync_id = self
            .connection
            .query(
                "SELECT sync_id FROM identities WHERE id = ?1 AND vault_id = ?2 AND sync_id = ?3",
                (identity_id, vault.as_str(), sync_id),
            )
            .await?
            .next()
            .await?
            .ok_or_else(|| rejected("The restored identity ID does not match the backup."))?
            .get::<String>(0)?;
        let identity = Source {
            sync_id: expected_sync_id,
            username: restored.username,
            reference: String::new(),
        };
        install_active(
            &self.connection,
            vault,
            key,
            identity_id,
            &identity,
            password,
        )
        .await?;
        let changed = self
            .connection
            .execute(
                "UPDATE identities SET password_secret_ref = ?1
             WHERE id = ?2 AND vault_id = ?3 AND password_secret_ref IS NULL",
                (VAULT_IDENTITY_PASSWORD_MARKER, identity_id, vault.as_str()),
            )
            .await?;
        if changed != 1 {
            return Err(rejected(
                "The restored identity changed before password installation.",
            ));
        }
        tracing::debug!("Restored an authenticated identity password to the encrypted vault");
        Ok(())
    }

    /// Save a password identity directly in an unlocked vault. For edits of
    /// an existing credential, prepare a new authenticated envelope without
    /// writing a device account; keep the retired legacy reference for recovery.
    pub async fn save_password_identity_in_vault(
        &mut self,
        editing_id: Option<i64>,
        draft: &shellumi_core::NewIdentity,
        key: &VaultKey,
        new_password: Option<&SecretString>,
    ) -> Result<i64, StorageError> {
        if draft.auth_method != AuthMethod::Password
            || draft.key_path.is_some()
            || draft.passphrase_secret_ref.is_some()
            || draft.certificate_path.is_some()
            || !self.matches_identity_vault_key(key)
        {
            return Err(rejected(
                "An unlocked vault and a password-only identity are required.",
            ));
        }
        let name = crate::validated_name(&draft.name)?;
        let username = draft.username.trim();
        if username.is_empty()
            || username == "-"
            || username
                .chars()
                .any(|ch| ch.is_whitespace() || ch.is_control())
        {
            return Err(rejected("Enter the username for the password identity."));
        }
        if new_password.is_some_and(|password| !valid(password.expose_secret())) {
            return Err(rejected("Enter a nonempty password of at most 4096 bytes."));
        }
        let vault = self.vault_id().clone();
        self.connection.execute("BEGIN IMMEDIATE", ()).await?;
        let save = async {
            if !self.supports_vault_host_passwords().await? {
                return Err(rejected("This vault cannot save password identities until its sync format supports them."));
            }
            let tag_data = serde_json::to_string(&draft.tags)
                .map_err(|_| rejected("Could not save identity tags."))?;
            let method = serde_json::to_string(&AuthMethod::Password)
                .map_err(|_| rejected("Could not save the authentication method."))?;
            let (id, sync_id, previous, retired_ref) = if let Some(id) = editing_id {
                let row = self.connection.query(
                    "SELECT i.sync_id, i.username, i.password_secret_ref, p.retired_os_ref
                     FROM identities i LEFT JOIN vault_identity_passwords p
                     ON p.identity_id = i.id AND p.vault_id = i.vault_id
                     WHERE i.id = ?1 AND i.vault_id = ?2",
                    (id, vault.as_str()),
                ).await?.next().await?.ok_or(StorageError::InvalidIdentityReference)?;
                let sync_id = row.get::<Option<String>>(0)?
                    .ok_or_else(|| rejected("The identity is missing its stable vault ID."))?;
                let old_user = row.get::<String>(1)?;
                let old_ref = row.get::<Option<String>>(2)?;
                let retired_ref = row.get::<Option<String>>(3)?
                    .or_else(|| old_ref.clone().filter(|reference| reference.starts_with("keychain://")));
                let existing = if new_password.is_none()
                    && old_ref.as_deref() == Some(VAULT_IDENTITY_PASSWORD_MARKER)
                    && username == old_user
                {
                    Some(read_active(&self.connection, &vault, key, id, &active_binding(&sync_id, &old_user)).await?)
                } else {
                    None
                };
                if new_password.is_none() && existing.is_none() {
                    return Err(rejected("Enter the password to move it to the vault or change the username."));
                }
                self.connection.execute(
                    "UPDATE identities SET name = ?1, username = ?2, auth_method = ?3,
                     key_path = NULL, passphrase_secret_ref = NULL, certificate_path = NULL,
                     tags = ?4, comment = ?5, updated_at = CURRENT_TIMESTAMP
                     WHERE id = ?6 AND vault_id = ?7",
                    (name, username, method.as_str(), tag_data.as_str(), draft.comment.as_deref(), id, vault.as_str()),
                ).await?;
                self.connection.execute(
                    "DELETE FROM vault_identity_passwords WHERE identity_id = ?1 AND vault_id = ?2",
                    (id, vault.as_str()),
                ).await?;
                (id, sync_id, existing, retired_ref)
            } else {
                if new_password.is_none() {
                    return Err(rejected("Enter the password for this identity."));
                }
                let mut row = draft.clone();
                row.password_secret_ref = None;
                let id = self.insert_identity(&row).await?;
                let sync_id = self.connection.query(
                    "SELECT sync_id FROM identities WHERE id = ?1 AND vault_id = ?2",
                    (id, vault.as_str()),
                ).await?.next().await?.ok_or(StorageError::InvalidIdentityReference)?.get::<String>(0)?;
                (id, sync_id, None, None)
            };
            let secret = new_password.or(previous.as_ref())
                .ok_or_else(|| rejected("The password is missing."))?;
            let binding = Source { sync_id, username: username.into(), reference: retired_ref.unwrap_or_default() };
            install_active(&self.connection, &vault, key, id, &binding, secret).await?;
            let changed = self.connection.execute(
                "UPDATE identities SET password_secret_ref = ?1 WHERE id = ?2 AND vault_id = ?3",
                (VAULT_IDENTITY_PASSWORD_MARKER, id, vault.as_str()),
            ).await?;
            if changed != 1 {
                return Err(rejected("The identity changed before the password could be saved."));
            }
            Ok(id)
        }.await;
        match save {
            Ok(id) => {
                if let Err(error) = self.connection.execute("COMMIT", ()).await {
                    if self.connection.execute("ROLLBACK", ()).await.is_err() {
                        tracing::error!("Could not roll back identity password transaction");
                    }
                    return Err(error.into());
                }
                tracing::debug!("Saved the password identity in an encrypted vault");
                Ok(id)
            }
            Err(error) => {
                self.connection.execute("ROLLBACK", ()).await?;
                Err(error)
            }
        }
    }

    /// Atomically activate an already verified staging record. Original OS
    /// credential references are retained for a later verified cleanup pass.
    /// Only supported offline personal vaults can opt in to this draft path.
    pub async fn activate_staged_identity_password(
        &mut self,
        identity_id: i64,
        key: &VaultKey,
    ) -> Result<bool, StorageError> {
        if !self.matches_identity_vault_key(key) {
            return Err(rejected(
                "Unlock the owning encrypted vault before activating passwords.",
            ));
        }
        let vault = self.vault_id().clone();
        if vault.as_str() != crate::LEGACY_LOCAL_VAULT_ID {
            return Err(rejected(
                "This vault's sync format has not been enabled for password migration.",
            ));
        }
        let tx = self
            .connection
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .await?;
        let activation = async {
            let local = tx
                .query(
                    "SELECT 1 FROM vault_contexts WHERE id = ?1 AND server_connection_id IS NULL
                     AND server_vault_id IS NULL AND (sync_enabled = 0 OR EXISTS (
                         SELECT 1 FROM vault_directories
                         WHERE id = 'drive_password_format_accepted:' || ?1 AND encrypted_data = 'v4'
                     ))",
                    (vault.as_str(),),
                ).await?.next().await?.is_some();
            if !local {
                return Err(rejected("This vault's sync format has not been enabled for password migration."));
            }
            let Some(identity) = source(&tx, &vault, identity_id).await? else {
                return Ok(false);
            };
            if identity.reference == VAULT_IDENTITY_PASSWORD_MARKER {
                let binding = active_binding(&identity.sync_id, &identity.username);
                let _ = read_active(&tx, &vault, key, identity_id, &binding).await?;
                return Ok(true);
            }
            let binding = identity.binding();
            let Some(password) = read_staged(&tx, &vault, key, identity_id, &binding).await? else {
                return Err(rejected("Stage and verify this identity password before activating it."));
            };
            install_active(&tx, &vault, key, identity_id, &identity, &password).await?;
            let switched = tx.execute(
                "UPDATE identities SET password_secret_ref = ?1, updated_at = CURRENT_TIMESTAMP
                 WHERE id = ?2 AND vault_id = ?3 AND password_secret_ref = ?4",
                 (VAULT_IDENTITY_PASSWORD_MARKER, identity_id, vault.as_str(), identity.reference.as_str()),
            ).await?;
            let cleared = tx.execute(
                "DELETE FROM vault_staged_identity_passwords WHERE identity_id = ?1 AND vault_id = ?2 AND binding = ?3",
                (identity_id, vault.as_str(), binding.as_str()),
            ).await?;
            if switched != 1 || cleared != 1 {
                return Err(rejected("The identity changed before password activation."));
            }
            Ok(true)
        }.await;
        match activation {
            Ok(changed) => {
                tx.commit().await?;
                tracing::debug!(
                    active = changed,
                    "Finished vault identity password activation"
                );
                Ok(changed)
            }
            Err(error) => {
                tx.rollback().await?;
                Err(error)
            }
        }
    }

    /// Prepare an encrypted migration record for a vault-owned Password identity.
    /// Returns false for identities without a saved password. Repeating the same
    /// preparation verifies the existing record without another OS lookup.
    /// The original reference stays active until a separate coordinated cutover.
    pub async fn stage_legacy_identity_password(
        &mut self,
        identity_id: i64,
        key: &VaultKey,
        backend: &dyn CredentialStore,
    ) -> Result<bool, StorageError> {
        if !self.matches_identity_vault_key(key) {
            return Err(rejected(
                "Unlock the owning encrypted vault before migrating passwords.",
            ));
        }
        let vault = self.vault_id().clone();
        let Some(candidate) = source(&self.connection, &vault, identity_id).await? else {
            return Ok(false);
        };
        if candidate.reference == VAULT_IDENTITY_PASSWORD_MARKER {
            return self
                .resolve_active_identity_password(identity_id, &candidate.username, Some(key))
                .await
                .map(|_| true);
        }
        let binding = candidate.binding();
        let secrets = VaultCredentialStore::new(backend, &vault);
        // Do not use the older permissive unscoped resolver for migration.
        secrets
            .validate_reference(&candidate.reference)
            .map_err(|_| rejected("The old password reference is not owned by this vault."))?;
        if read_staged(&self.connection, &vault, key, identity_id, &binding)
            .await?
            .is_some()
        {
            return Ok(true);
        }
        // This may require OS authorization. Ask before opening a write
        // transaction, then verify the source again under the write lock.
        let password = secrets
            .resolve(&candidate.reference)
            .map_err(|_| rejected("Could not read the old saved password."))?
            .filter(|secret| valid(secret.expose_secret()))
            .ok_or_else(|| rejected("The old saved password is missing or unsupported."))?;
        let sealed = VaultCipher::new(key, &vault)
            .encrypt_record(&binding, password.expose_secret().as_bytes())?;
        let encoded = serde_json::to_string(&sealed)
            .map_err(|_| rejected("Could not encode the staged password."))?;
        let tx = self
            .connection
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .await?;
        let staged = async {
            let current = source(&tx, &vault, identity_id).await?;
            if !current.is_some_and(|current| current.binding() == binding) {
                return Err(rejected("The identity changed during migration. Try again."));
            }
            if read_staged(&tx, &vault, key, identity_id, &binding)
                .await?
                .is_some()
            {
                return Ok(());
            }
            let changed = tx
                .execute(
                    "INSERT INTO vault_staged_identity_passwords (identity_id, vault_id, binding, envelope)
                     VALUES (?1, ?2, ?3, ?4)
                     ON CONFLICT(identity_id) DO UPDATE SET binding = excluded.binding, envelope = excluded.envelope
                     WHERE vault_staged_identity_passwords.vault_id = excluded.vault_id",
                    (identity_id, vault.as_str(), binding.as_str(), encoded.as_str()),
                )
                .await?;
            if changed != 1
                || read_staged(&tx, &vault, key, identity_id, &binding)
                    .await?
                    .as_ref()
                    != Some(&password)
            {
                return Err(rejected("The staged password failed its readback check."));
            }
            Ok(())
        }
        .await;
        if let Err(error) = staged {
            tx.rollback().await?;
            return Err(error);
        }
        tx.commit().await?;
        tracing::debug!("Verified and staged an identity password in its encrypted vault");
        Ok(true)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use shellumi_core::{EphemeralCredentialStore, NewIdentity};

    #[tokio::test]
    async fn staged_identity_password_survives_reopen_without_changing_legacy_credential() {
        let temp = tempfile::tempdir().unwrap();
        let path = temp.path().join("migration.db");
        let path = path.to_str().unwrap();
        let key = VaultKey::generate().unwrap();
        let backend = EphemeralCredentialStore::new();
        let mut store = HostStore::open_with_key(path, Some(&key)).await.unwrap();
        let secrets = VaultCredentialStore::new(&backend, store.vault_id());
        let password = "synthetic identity fixture";
        let reference = secrets.store_unique("password", password).unwrap();
        let mut input = NewIdentity::new("Fixture", "user", AuthMethod::Password).unwrap();
        input.password_secret_ref = Some(reference.clone());
        let id = store.create_identity(&input).await.unwrap();

        // A schema-37 vault retains the original reference through the
        // ordinary encrypted checkpoint and transactional schema upgrade.
        store
            .connection
            .execute("DROP TABLE vault_staged_identity_passwords", ())
            .await
            .unwrap();
        store
            .connection
            .execute("DROP TABLE vault_identity_passwords", ())
            .await
            .unwrap();
        store
            .connection
            .execute("DROP TABLE vault_retired_host_passwords", ())
            .await
            .unwrap();
        store
            .connection
            .execute("PRAGMA user_version = 37", ())
            .await
            .unwrap();
        drop(store);
        let mut store = HostStore::open_existing_with_key(path, Some(&key))
            .await
            .unwrap();
        let backup = std::fs::read_dir(temp.path())
            .unwrap()
            .map(|entry| entry.unwrap().path())
            .find(|path| path.is_dir())
            .unwrap()
            .join("migration.db");
        let backup_db = crate::schema_upgrade::open_database(backup.to_str().unwrap(), Some(&key))
            .await
            .unwrap();
        let backup_connection = backup_db.connect().unwrap();
        assert_eq!(
            crate::schema_upgrade::version(&backup_connection)
                .await
                .unwrap(),
            37
        );
        assert_eq!(
            source(&backup_connection, store.vault_id(), id)
                .await
                .unwrap()
                .unwrap()
                .reference,
            reference
        );

        let other_key = VaultKey::generate().unwrap();
        assert!(store
            .stage_legacy_identity_password(id, &other_key, &backend)
            .await
            .is_err());
        assert!(store
            .stage_legacy_identity_password(id, &key, &backend)
            .await
            .unwrap());
        assert_eq!(
            secrets
                .resolve(&reference)
                .unwrap()
                .unwrap()
                .expose_secret(),
            password
        );
        drop(store);

        let mut store = HostStore::open_with_key(path, Some(&key)).await.unwrap();
        let empty_backend = EphemeralCredentialStore::new();
        assert!(store
            .stage_legacy_identity_password(id, &key, &empty_backend)
            .await
            .unwrap());
        let saved = store.get_identity(id).await.unwrap().unwrap();
        assert_eq!(
            saved.password_secret_ref.as_deref(),
            Some(reference.as_str())
        );

        let mut changed = input;
        changed.username = "different".into();
        assert!(store.update_identity(id, &changed).await.unwrap());
        assert!(store
            .activate_staged_identity_password(id, &key)
            .await
            .is_err());
        assert_eq!(
            store
                .get_identity(id)
                .await
                .unwrap()
                .unwrap()
                .password_secret_ref,
            Some(reference.clone())
        );
        // The old staged record must not satisfy migration after changing the login.
        assert!(store
            .stage_legacy_identity_password(id, &key, &empty_backend)
            .await
            .is_err());
    }

    #[tokio::test]
    async fn activated_password_reads_from_vault_and_preserves_old_secret() {
        let key = VaultKey::generate().unwrap();
        let backend = EphemeralCredentialStore::new();
        let mut store = HostStore::open_with_key(":memory:", Some(&key))
            .await
            .unwrap();
        let scoped = VaultCredentialStore::new(&backend, store.vault_id());
        let password = "synthetic activation fixture";
        let reference = scoped.store_unique("password", password).unwrap();
        let mut input = NewIdentity::new("Fixture", "user", AuthMethod::Password).unwrap();
        input.password_secret_ref = Some(reference.clone());
        let id = store.create_identity(&input).await.unwrap();
        assert!(store
            .activate_staged_identity_password(id, &key)
            .await
            .is_err());
        assert!(store
            .stage_legacy_identity_password(id, &key, &backend)
            .await
            .unwrap());
        assert!(store
            .activate_staged_identity_password(id, &key)
            .await
            .unwrap());
        assert!(store
            .activate_staged_identity_password(id, &key)
            .await
            .unwrap());
        let identity = store.get_identity(id).await.unwrap().unwrap();
        assert_eq!(
            identity.password_secret_ref.as_deref(),
            Some(VAULT_IDENTITY_PASSWORD_MARKER)
        );
        assert_eq!(
            store
                .resolve_active_identity_password(id, "user", Some(&key))
                .await
                .unwrap()
                .expose_secret(),
            password
        );
        assert!(store
            .resolve_active_identity_password(id, "changed", Some(&key))
            .await
            .is_err());
        assert!(store
            .resolve_active_identity_password(id, "user", None)
            .await
            .is_err());
        assert!(store.update_identity(id, &input).await.is_err());
        assert!(store
            .set_vault_sync_enabled(crate::LEGACY_LOCAL_VAULT_ID, true)
            .await
            .unwrap());
        assert_eq!(
            scoped.resolve(&reference).unwrap().unwrap().expose_secret(),
            password
        );
        assert!(store.is_credential_ref_in_use(&reference).await.unwrap());
        let empty_backend = EphemeralCredentialStore::new();
        let backup = store
            .export_credential_inventory(&key, &empty_backend)
            .await
            .unwrap();
        let mut restored = HostStore::open_with_key(":memory:", Some(&key))
            .await
            .unwrap();
        restored
            .restore_credential_inventory(&key, &empty_backend, &backup)
            .await
            .unwrap();
        let restored_identity = restored
            .get_identity_by_name("Fixture")
            .await
            .unwrap()
            .unwrap();
        assert_eq!(
            restored_identity.password_secret_ref.as_deref(),
            Some(VAULT_IDENTITY_PASSWORD_MARKER)
        );
        assert_eq!(
            restored
                .resolve_active_identity_password(restored_identity.id, "user", Some(&key))
                .await
                .unwrap()
                .expose_secret(),
            password
        );
        store
            .connection
            .execute(
                "UPDATE vault_identity_passwords SET envelope = 'invalid' WHERE identity_id = ?1",
                (id,),
            )
            .await
            .unwrap();
        assert!(store
            .resolve_active_identity_password(id, "user", Some(&key))
            .await
            .is_err());
    }

    #[tokio::test]
    async fn new_identity_and_password_rotation_need_no_device_store() {
        let key = VaultKey::generate().unwrap();
        let mut store = HostStore::open_with_key(":memory:", Some(&key))
            .await
            .unwrap();
        let mut input = NewIdentity::new("Fixture", "operator", AuthMethod::Password).unwrap();
        let older = SecretString::new("old synthetic identity password".into());
        let current = SecretString::new("current synthetic identity password".into());
        let id = store
            .save_password_identity_in_vault(None, &input, &key, Some(&older))
            .await
            .unwrap();
        input.name = "Renamed fixture".into();
        assert_eq!(
            store
                .save_password_identity_in_vault(Some(id), &input, &key, None)
                .await
                .unwrap(),
            id
        );
        assert_eq!(
            store
                .resolve_active_identity_password(id, "operator", Some(&key))
                .await
                .unwrap(),
            older
        );
        input.username = "changed".into();
        assert!(store
            .save_password_identity_in_vault(Some(id), &input, &key, None)
            .await
            .is_err());
        store
            .save_password_identity_in_vault(Some(id), &input, &key, Some(&current))
            .await
            .unwrap();
        assert!(store
            .resolve_active_identity_password(id, "operator", Some(&key))
            .await
            .is_err());
        assert_eq!(
            store
                .resolve_active_identity_password(id, "changed", Some(&key))
                .await
                .unwrap(),
            current
        );
    }

    #[tokio::test]
    async fn migration_does_not_read_another_vaults_credential() {
        let key = VaultKey::generate().unwrap();
        let backend = EphemeralCredentialStore::new();
        let mut store = HostStore::open_with_key(":memory:", Some(&key))
            .await
            .unwrap();
        let foreign = VaultId::new("foreign").unwrap();
        let reference = VaultCredentialStore::new(&backend, &foreign)
            .store_unique("password", "foreign synthetic fixture")
            .unwrap();
        let mut input = NewIdentity::new("Fixture", "user", AuthMethod::Password).unwrap();
        input.password_secret_ref = Some(reference);
        let id = store.create_identity(&input).await.unwrap();
        assert!(store
            .stage_legacy_identity_password(id, &key, &backend)
            .await
            .is_err());
    }
}
