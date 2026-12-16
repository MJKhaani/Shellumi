//! Credential records shared by manual recovery and a future capability-gated Drive revision.
use crate::portable_ssh_keys::{is_portable_ssh_identity, PortableSshKeyRecord};
use crate::{
    group_backup::Inventory, host_password, HostStore, SavedHost, SavedIdentity, StorageError,
};
use serde::{Deserialize, Serialize};
use shellumi_core::{
    AuthMethod, CredentialStore, EncryptedEnvelope, SecretString, VaultCipher,
    VaultCredentialStore, VaultKey,
};
use std::collections::BTreeMap;

const FORMAT: &str = "shellumi-credential-inventory";
const VERSION: u32 = 2;
const TAG: &str = "credential-inventory:v2";

/// Authenticated backup for restoring supported password credentials and group inventory.
/// A new device must first recover and unlock the original vault DEK.
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CredentialInventoryBackup {
    format: String,
    format_version: u32,
    vault_id: String,
    pub(crate) envelope: EncryptedEnvelope,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct CredentialInventory {
    pub(crate) inventory: Inventory,
    pub(crate) credentials: PortableCredentialRecords,
}

#[derive(Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct PortableCredentialRecords {
    hosts: BTreeMap<String, EncryptedEnvelope>,
    // Old readers reject this credential-bearing format extension rather than
    // restoring the inventory while silently dropping saved SSH credentials.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    ssh_hosts: BTreeMap<String, EncryptedEnvelope>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    vault_ssh_hosts: BTreeMap<String, EncryptedEnvelope>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    ssh_key_identities: BTreeMap<String, PortableSshKeyRecord>,
    identities: BTreeMap<String, EncryptedEnvelope>,
    // Old readers reject this field instead of restoring it to Keychain or
    // accepting an inventory that lost its saved password.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    vault_password_identities: BTreeMap<String, EncryptedEnvelope>,
}

fn invalid(message: &'static str) -> StorageError {
    tracing::warn!(reason = message, "Rejected portable credential operation");
    StorageError::Serialization(message.into())
}

fn identity_binding(id: &str, identity: &SavedIdentity) -> String {
    format!(
        "identity-password:v1:{}",
        serde_json::to_string(&(
            id,
            &identity.name,
            &identity.username,
            &identity.auth_method
        ))
        .expect("identity password binding is serializable")
    )
}

fn envelope_supported(envelope: &EncryptedEnvelope) -> bool {
    envelope.format_version == 1
        && envelope.suite == "aes256gcm_dek_v1"
        && envelope.key_epoch == 1
        && envelope.salt.is_empty()
        && envelope.kdf_iterations == 0
        && envelope.argon2_m_cost.is_none()
        && envelope.argon2_t_cost.is_none()
        && envelope.argon2_p_cost.is_none()
}

fn decrypt_password(
    cipher: &VaultCipher<'_>,
    tag: &str,
    envelope: &EncryptedEnvelope,
) -> Result<SecretString, StorageError> {
    if !envelope_supported(envelope) {
        return Err(invalid("Unsupported credential encryption envelope."));
    }
    let plaintext = cipher.decrypt_record(tag, envelope)?;
    let value = std::str::from_utf8(&plaintext)
        .map_err(|_| invalid("Invalid password in credential backup."))?;
    if value.is_empty() {
        return Err(invalid("Empty password in credential backup."));
    }
    Ok(SecretString::new(value.to_owned()))
}

fn scoped_secret(
    secrets: &VaultCredentialStore<'_>,
    reference: &str,
) -> Result<SecretString, StorageError> {
    secrets
        .resolve(reference)
        .map_err(|_| invalid("Cannot retrieve a vault-owned saved password."))?
        .filter(|secret| !secret.expose_secret().is_empty())
        .ok_or_else(|| invalid("A saved password is missing on this device."))
}

fn ssh_password(secret: &SecretString) -> Result<(), StorageError> {
    if !shellumi_core::connection::is_askpass_secret_supported(secret.expose_secret()) {
        return Err(invalid(
            "Saved SSH passwords must be a single credential line.",
        ));
    }
    Ok(())
}

fn host_tag(id: &str, host: &SavedHost) -> String {
    host_password::binding(
        id,
        &host.destination,
        &host.protocol,
        host.protocol_config.as_deref(),
    )
}

impl HostStore {
    pub(crate) async fn ensure_credential_backup_key(
        &self,
        key: &VaultKey,
    ) -> Result<(), StorageError> {
        let proposed = ring::digest::digest(&ring::digest::SHA256, key.expose_bytes());
        if !self.supports_vault_host_passwords().await?
            || !self
                .database_key_fingerprint
                .as_ref()
                .is_some_and(|current| current.as_ref() == proposed.as_ref())
        {
            return Err(invalid(
                "The original local vault key and an encrypted personal vault are required.",
            ));
        }
        Ok(())
    }

    // The calling backup/revision transaction must take a consistent inventory snapshot.
    pub(crate) async fn collect_portable_credentials(
        &self,
        key: &VaultKey,
        credentials: &dyn CredentialStore,
    ) -> Result<PortableCredentialRecords, StorageError> {
        let cipher = VaultCipher::new(key, self.vault_id());
        let secrets = VaultCredentialStore::new(credentials, self.vault_id());
        let mut records = PortableCredentialRecords::default();
        let host_ids = self.backup_ids("hosts").await?;
        for host in self.list().await? {
            let config: serde_json::Value = host
                .protocol_config
                .as_deref()
                .map(serde_json::from_str)
                .transpose()
                .map_err(|_| invalid("Invalid host credential settings."))?
                .unwrap_or_default();
            let reference = config
                .get("host_secret_ref")
                .and_then(|value| value.as_str());
            let vault_password = host_password::has_marker(host.protocol_config.as_deref());
            if ["host_key_path", "host_passphrase_ref"].iter().any(|name| {
                config
                    .get(name)
                    .and_then(|value| value.as_str())
                    .is_some_and(|value| !value.is_empty())
            }) {
                return Err(invalid(
                    "External host key files and key passphrases are not portable.",
                ));
            }
            if !vault_password && reference.is_none() {
                if config
                    .get("local_credentials_required")
                    .and_then(|value| value.as_bool())
                    == Some(true)
                {
                    return Err(invalid(
                        "A required host credential is missing on this device.",
                    ));
                }
                continue;
            }
            let ssh = host.protocol == "ssh" && reference.is_some() && !vault_password;
            let vault_ssh = matches!(host.protocol.as_str(), "ssh" | "mosh")
                && vault_password
                && reference.is_none();
            let desktop = (matches!(host.protocol.as_str(), "rdp" | "vnc")
                && !(vault_password && reference.is_some()))
                || (host.protocol == "winrm" && vault_password && reference.is_none());
            if !(ssh || desktop || vault_ssh) || host.identity_id.is_some() {
                return Err(invalid(
                    "Direct portable host passwords require an unambiguous SSH, Mosh, RDP, VNC or WinRM profile.",
                ));
            }
            let secret = if let Some(reference) = reference {
                scoped_secret(&secrets, reference)?
            } else {
                self.resolve_vault_host_password(&host, Some(key))
                    .await?
                    .ok_or_else(|| invalid("A vault-backed host password is missing."))?
            };
            let id = host_ids
                .get(&host.id)
                .ok_or_else(|| invalid("Host is missing a portable ID."))?;
            let records = if ssh {
                ssh_password(&secret)?;
                &mut records.ssh_hosts
            } else if vault_ssh {
                ssh_password(&secret)?;
                &mut records.vault_ssh_hosts
            } else {
                &mut records.hosts
            };
            if records
                .insert(
                    id.clone(),
                    cipher
                        .encrypt_record(&host_tag(id, &host), secret.expose_secret().as_bytes())?,
                )
                .is_some()
            {
                return Err(invalid("Duplicate portable host ID."));
            }
        }
        let identity_ids = self.backup_ids("identities").await?;
        for identity in self.list_identities().await? {
            if is_portable_ssh_identity(&identity) {
                let (stable, record) = self.portable_ssh_record(&identity).await?;
                // Authenticate the stored blob before publishing a backup.
                let _ = record.open(&cipher, stable)?;
                if records
                    .ssh_key_identities
                    .insert(stable.to_string(), record)
                    .is_some()
                {
                    return Err(invalid("Duplicate portable SSH identity ID."));
                }
                continue;
            }
            if identity.key_path.is_some()
                || identity.certificate_path.is_some()
                || identity.passphrase_secret_ref.is_some()
                || matches!(
                    identity.auth_method,
                    AuthMethod::Certificate { .. } | AuthMethod::PublicKey { .. }
                )
            {
                return Err(invalid(
                    "External identity keys, certificates and key passphrases are not portable.",
                ));
            }
            let Some(reference) = &identity.password_secret_ref else {
                continue;
            };
            if identity.auth_method != AuthMethod::Password {
                return Err(invalid(
                    "Only saved Password identities carry credentials in this backup.",
                ));
            }
            let secret = if reference == crate::VAULT_IDENTITY_PASSWORD_MARKER {
                self.resolve_active_identity_password(identity.id, &identity.username, Some(key))
                    .await?
            } else {
                scoped_secret(&secrets, reference)?
            };
            let id = identity_ids
                .get(&identity.id)
                .ok_or_else(|| invalid("Identity is missing a portable ID."))?;
            let identity_records = if reference == crate::VAULT_IDENTITY_PASSWORD_MARKER {
                &mut records.vault_password_identities
            } else {
                &mut records.identities
            };
            if identity_records
                .insert(
                    id.clone(),
                    cipher.encrypt_record(
                        &identity_binding(id, &identity),
                        secret.expose_secret().as_bytes(),
                    )?,
                )
                .is_some()
            {
                return Err(invalid("Duplicate portable identity ID."));
            }
        }
        Ok(records)
    }

    /// Build the typed v2 sealed inventory without publishing a Drive or Server revision.
    pub async fn export_credential_inventory(
        &self,
        key: &VaultKey,
        credentials: &dyn CredentialStore,
    ) -> Result<CredentialInventoryBackup, StorageError> {
        self.connection.execute("BEGIN", ()).await?;
        let result = async {
            self.ensure_credential_backup_key(key).await?;
            let payload = CredentialInventory {
                inventory: self.build_inventory(true).await?,
                credentials: self.collect_portable_credentials(key, credentials).await?,
            };
            CredentialInventoryBackup::seal(self.vault_id(), key, payload)
        }
        .await;
        self.finish_credential_inventory(result).await
    }

    pub(crate) async fn finish_credential_inventory<T>(
        &self,
        result: Result<T, StorageError>,
    ) -> Result<T, StorageError> {
        match result {
            Ok(result) => match self.connection.execute("COMMIT", ()).await {
                Ok(_) => Ok(result),
                Err(error) => {
                    if self.connection.execute("ROLLBACK", ()).await.is_err() {
                        tracing::error!("Credential inventory transaction rollback failed");
                    }
                    Err(error.into())
                }
            },
            Err(error) => {
                if self.connection.execute("ROLLBACK", ()).await.is_err() {
                    tracing::error!("Credential inventory transaction rollback failed");
                }
                Err(error)
            }
        }
    }

    /// Recover v2 inventory into an empty matching personal vault. The
    /// credential backend parameter is retained for API compatibility; restore
    /// never reads or writes device passwords, including older v2 records.
    pub async fn restore_credential_inventory(
        &mut self,
        key: &VaultKey,
        _credentials: &dyn CredentialStore,
        backup: &CredentialInventoryBackup,
    ) -> Result<(), StorageError> {
        let payload = backup.open(self.vault_id(), key)?;
        self.connection.execute("BEGIN IMMEDIATE", ()).await?;
        let result = async {
            self.ensure_credential_backup_key(key).await?;
            self.restore_inventory(payload.inventory, true).await?;
            self.install_portable_credentials(key, payload.credentials)
                .await
        }
        .await;
        self.finish_credential_inventory(result).await
    }

    async fn install_portable_credentials(
        &self,
        key: &VaultKey,
        mut records: PortableCredentialRecords,
    ) -> Result<(), StorageError> {
        let cipher = VaultCipher::new(key, self.vault_id());
        let host_ids = self.backup_ids("hosts").await?;
        for host in self.list().await? {
            let id = host_ids
                .get(&host.id)
                .ok_or_else(|| invalid("Missing restored host ID."))?;
            let (envelope, old_ssh, vault_ssh) = match (
                records.hosts.remove(id),
                records.ssh_hosts.remove(id),
                records.vault_ssh_hosts.remove(id),
            ) {
                (Some(envelope), None, None) => (envelope, false, false),
                (None, Some(envelope), None) => (envelope, true, false),
                (None, None, Some(envelope)) => (envelope, false, true),
                (None, None, None) => continue,
                _ => return Err(invalid("Duplicate restored host password.")),
            };
            if host.identity_id.is_some()
                || (old_ssh && host.protocol != "ssh")
                || (vault_ssh && !matches!(host.protocol.as_str(), "ssh" | "mosh"))
                || (!old_ssh
                    && !vault_ssh
                    && !matches!(host.protocol.as_str(), "rdp" | "vnc" | "winrm"))
            {
                return Err(invalid(
                    "Restored host password does not match its credential role or protocol.",
                ));
            }
            let secret = decrypt_password(&cipher, &host_tag(id, &host), &envelope)?;
            let mut config: serde_json::Map<String, serde_json::Value> = host
                .protocol_config
                .as_deref()
                .map(serde_json::from_str)
                .transpose()
                .map_err(|_| invalid("Invalid restored host settings."))?
                .unwrap_or_default();
            if old_ssh || vault_ssh {
                ssh_password(&secret)?;
            }
            config.insert(
                host_password::VAULT_HOST_PASSWORD_MARKER.into(),
                true.into(),
            );
            config.remove("local_credentials_required");
            config.remove("required_credential_kind");
            let config = serde_json::to_string(&config)
                .map_err(|_| invalid("Invalid restored host settings."))?;
            self.apply_vault_host_password_edit(
                crate::VaultHostPasswordEdit::Replace(key, &secret),
                host.id,
                id,
                &host.destination,
                &host.protocol,
                Some(&config),
            )
            .await?;
            self.connection
                .execute(
                    "UPDATE hosts SET protocol_config = ?1 WHERE id = ?2 AND vault_id = ?3",
                    (config.as_str(), host.id, self.vault_id().as_str()),
                )
                .await?;
        }
        let identity_ids = self.backup_ids("identities").await?;
        for identity in self.list_identities().await? {
            let id = identity_ids
                .get(&identity.id)
                .ok_or_else(|| invalid("Missing restored identity ID."))?;
            if is_portable_ssh_identity(&identity) {
                let record = records
                    .ssh_key_identities
                    .remove(id)
                    .ok_or_else(|| invalid("Missing portable SSH key record."))?;
                let stable = uuid::Uuid::parse_str(id)
                    .map_err(|_| invalid("Invalid portable SSH identity ID."))?;
                let _ = record.open(&cipher, stable)?;
                self.insert_portable_ssh_record(identity.id, stable, &record)
                    .await?;
                continue;
            }
            let envelope = match (
                records.identities.remove(id),
                records.vault_password_identities.remove(id),
            ) {
                (Some(envelope), None) | (None, Some(envelope)) => envelope,
                (None, None) => continue,
                (Some(_), Some(_)) => return Err(invalid("Duplicate restored identity password.")),
            };
            if identity.auth_method != AuthMethod::Password
                || identity.password_secret_ref.is_some()
            {
                return Err(invalid(
                    "Restored identity cannot receive a portable password.",
                ));
            }
            let secret = decrypt_password(&cipher, &identity_binding(id, &identity), &envelope)?;
            self.restore_active_identity_password(identity.id, id, key, &secret)
                .await?;
        }
        if !records.hosts.is_empty()
            || !records.ssh_hosts.is_empty()
            || !records.vault_ssh_hosts.is_empty()
            || !records.identities.is_empty()
            || !records.vault_password_identities.is_empty()
            || !records.ssh_key_identities.is_empty()
        {
            return Err(invalid(
                "Credential backup contains unresolved inventory records.",
            ));
        }
        Ok(())
    }
}

impl CredentialInventoryBackup {
    pub(crate) fn from_staged_envelope(
        vault: &shellumi_core::VaultId,
        envelope: EncryptedEnvelope,
    ) -> Self {
        Self {
            format: FORMAT.into(),
            format_version: VERSION,
            vault_id: vault.as_str().into(),
            envelope,
        }
    }

    pub(crate) fn seal(
        vault: &shellumi_core::VaultId,
        key: &VaultKey,
        payload: CredentialInventory,
    ) -> Result<Self, StorageError> {
        // All credential values have individually authenticated envelopes.
        let bytes = serde_json::to_vec(&payload)
            .map_err(|_| invalid("Could not encode credential inventory."))?;
        Ok(Self {
            format: FORMAT.into(),
            format_version: VERSION,
            vault_id: vault.as_str().into(),
            envelope: VaultCipher::new(key, vault).encrypt_record(TAG, &bytes)?,
        })
    }

    pub(crate) fn open(
        &self,
        vault: &shellumi_core::VaultId,
        key: &VaultKey,
    ) -> Result<CredentialInventory, StorageError> {
        if self.format != FORMAT
            || self.format_version != VERSION
            || self.vault_id != vault.as_str()
            || !envelope_supported(&self.envelope)
        {
            return Err(invalid("Unsupported or wrong-vault credential inventory."));
        }
        let payload = VaultCipher::new(key, vault).decrypt_record(TAG, &self.envelope)?;
        let payload: CredentialInventory = serde_json::from_slice(&payload)
            .map_err(|_| invalid("Invalid credential inventory."))?;
        if payload.inventory.vault_id != self.vault_id {
            return Err(invalid("Credential inventory vault mismatch."));
        }
        Ok(payload)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{desktop, VaultHostPasswordEdit, LEGACY_LOCAL_VAULT_ID};
    use shellumi_core::{EphemeralCredentialStore, NewIdentity, SshDestination};

    #[tokio::test]
    async fn portable_ssh_record_restores_without_original_path_and_rejects_missing_envelope() {
        use base64::{engine::general_purpose::STANDARD, Engine};
        use shellumi_core::{
            identity::encode_openssh_public_key, vault_ssh_key::inspect_encrypted_ssh_key,
        };

        fn push(out: &mut Vec<u8>, value: &[u8]) {
            out.extend((value.len() as u32).to_be_bytes());
            out.extend(value);
        }
        let mut bytes = b"openssh-key-v1\0".to_vec();
        push(&mut bytes, b"aes256-ctr");
        push(&mut bytes, b"bcrypt");
        let mut params = Vec::new();
        push(&mut params, &[2; 16]);
        params.extend(16u32.to_be_bytes());
        push(&mut bytes, &params);
        bytes.extend(1u32.to_be_bytes());
        push(
            &mut bytes,
            &encode_openssh_public_key("ssh-ed25519", &[7; 32]),
        );
        // Synthetic encryption payload exercises storage, not real SSH login.
        push(&mut bytes, &[3; 96]);
        let armor = format!(
            "-----BEGIN OPENSSH PRIVATE KEY-----\n{}\n-----END OPENSSH PRIVATE KEY-----\n",
            STANDARD
                .encode(bytes)
                .as_bytes()
                .chunks(70)
                .map(|line| std::str::from_utf8(line).unwrap())
                .collect::<Vec<_>>()
                .join("\n")
        );
        let fingerprint = inspect_encrypted_ssh_key(armor.as_bytes())
            .unwrap()
            .fingerprint;
        let dir = tempfile::tempdir().unwrap();
        let key = VaultKey::generate().unwrap();
        let creds = EphemeralCredentialStore::new();
        let mut source =
            HostStore::open_with_key(dir.path().join("source.db").to_str().unwrap(), Some(&key))
                .await
                .unwrap();
        let mut target =
            HostStore::open_with_key(dir.path().join("target.db").to_str().unwrap(), Some(&key))
                .await
                .unwrap();
        source
            .import_encrypted_ssh_identity(
                &key,
                "Switch identity",
                "operator",
                &fingerprint,
                armor.as_bytes(),
            )
            .await
            .unwrap();
        assert!(source
            .ensure_vault_host_password_export_allowed()
            .await
            .is_err());
        assert!(source
            .set_vault_sync_enabled(crate::LEGACY_LOCAL_VAULT_ID, true)
            .await
            .unwrap());
        let ordinary = NewIdentity::new("Switch identity", "operator", AuthMethod::Agent).unwrap();
        let imported = source
            .get_identity_by_name("Switch identity")
            .await
            .unwrap()
            .unwrap();
        assert!(source
            .update_identity(imported.id, &ordinary)
            .await
            .is_err());
        let forged = NewIdentity::new("Forged", "operator", imported.auth_method).unwrap();
        assert!(source.create_identity(&forged).await.is_err());
        let saved_destination = SshDestination::new("shellumi-ssh.test", "operator", 22).unwrap();
        source
            .add_full(
                "Switch terminal",
                &saved_destination,
                None,
                &[],
                None,
                None,
                "ssh",
                None,
                Some(imported.id),
            )
            .await
            .unwrap();
        let backup = source
            .export_credential_inventory(&key, &creds)
            .await
            .unwrap();
        let mut missing = backup.open(source.vault_id(), &key).unwrap();
        missing.credentials.ssh_key_identities.clear();
        let broken = CredentialInventoryBackup::seal(source.vault_id(), &key, missing).unwrap();
        assert!(target
            .restore_credential_inventory(&key, &creds, &broken)
            .await
            .is_err());
        assert!(target.list_identities().await.unwrap().is_empty());
        drop(source);
        target
            .restore_credential_inventory(&key, &creds, &backup)
            .await
            .unwrap();
        let identity = target
            .get_identity_by_name("Switch identity")
            .await
            .unwrap()
            .unwrap();
        assert!(identity.key_path.is_none());
        let restored = target
            .read_encrypted_ssh_identity(&key, identity.id)
            .await
            .unwrap();
        assert_eq!(restored.as_slice(), armor.as_bytes());
        let restored_host = target.list().await.unwrap().pop().unwrap();
        let scoped_db = dir.path().join("target.db");
        let target_path = scoped_db.to_str().unwrap();
        assert!(crate::desktop::resolve_connection_with_key(
            target_path,
            restored_host.id,
            Some(crate::LEGACY_LOCAL_VAULT_ID),
            Some(&key)
        )
        .await
        .unwrap_err()
        .contains("directly"));
        let launch = crate::desktop::resolve_interactive_saved_ssh(
            target_path,
            restored_host.id,
            crate::LEGACY_LOCAL_VAULT_ID,
            Some(&key),
        )
        .await
        .unwrap();
        let crate::desktop::SavedSshLaunch::Imported(imported) = launch else {
            panic!("restored host did not resolve its imported identity");
        };
        let route = imported
            .prepare(|ciphertext| {
                assert_eq!(ciphertext, armor.as_bytes());
                Ok(dir
                    .path()
                    .join("synthetic-unused-key-path")
                    .display()
                    .to_string())
            })
            .unwrap();
        assert!(route
            .identity_file
            .as_deref()
            .unwrap()
            .ends_with("synthetic-unused-key-path"));
        assert!(route.password_ref.is_none() && route.passphrase_ref.is_none());

        let wrong_key = VaultKey::generate().unwrap();
        assert!(target
            .read_encrypted_ssh_identity(&wrong_key, identity.id)
            .await
            .is_err());
        // Moving storage must retain the restored host's linked identity.
        let replacement = dir.path().join("retained-original");
        let path = replacement.to_str().unwrap();
        assert!(target
            .move_vault_ssh_identity_to_file(&key, &identity, path, b"not a matching SSH key",)
            .await
            .is_err());
        assert!(target
            .read_encrypted_ssh_identity(&key, identity.id)
            .await
            .is_ok());
        assert_eq!(
            target
                .move_vault_ssh_identity_to_file(&key, &identity, path, armor.as_bytes(),)
                .await
                .unwrap(),
            identity.id
        );
        let file_identity = target.get_identity(identity.id).await.unwrap().unwrap();
        assert_eq!(file_identity.ssh_key_storage_label(), Some("File"));
        assert_eq!(file_identity.key_path.as_deref(), Some(path));
        assert!(target
            .read_encrypted_ssh_identity(&key, identity.id)
            .await
            .is_err());
        assert!(target
            .move_file_ssh_identity_to_vault(&key, &identity, armor.as_bytes())
            .await
            .is_err());
        // A meaningful certificate path must still block conversion.
        target
            .connection
            .execute(
                "UPDATE identities SET certificate_path = ?1 WHERE id = ?2",
                ("synthetic-user-cert.pub", identity.id),
            )
            .await
            .unwrap();
        let certificate_identity = target.get_identity(identity.id).await.unwrap().unwrap();
        assert!(!certificate_identity.can_link_ssh_key_file());
        assert!(target
            .move_file_ssh_identity_to_vault(&key, &certificate_identity, armor.as_bytes())
            .await
            .is_err());

        // Older vaults may encode absent optional credentials as blank strings.
        target.connection.execute(
            "UPDATE identities SET certificate_path = ?1, password_secret_ref = ?2 WHERE id = ?3",
            ("", " ", identity.id),
        ).await.unwrap();
        let legacy_file_identity = target.get_identity(identity.id).await.unwrap().unwrap();
        assert!(legacy_file_identity.can_link_ssh_key_file());
        assert_eq!(
            target
                .move_file_ssh_identity_to_vault(&key, &legacy_file_identity, armor.as_bytes(),)
                .await
                .unwrap(),
            identity.id
        );
        let vault_identity = target.get_identity(identity.id).await.unwrap().unwrap();
        assert_eq!(vault_identity.ssh_key_storage_label(), Some("Vault"));
        assert!(vault_identity.key_path.is_none());
        assert!(vault_identity.certificate_path.is_none());
        assert!(vault_identity.password_secret_ref.is_none());
        assert!(target
            .read_encrypted_ssh_identity(&key, identity.id)
            .await
            .is_ok());
        assert_eq!(
            target.list().await.unwrap()[0].identity_id,
            Some(identity.id)
        );
        assert!(target.delete_identity(identity.id).await.unwrap());
        assert!(target
            .ensure_vault_host_password_export_allowed()
            .await
            .is_ok());
    }

    #[tokio::test]
    async fn restores_ciphertext_inventory_and_credentials_to_a_fresh_device() {
        let directory = tempfile::tempdir().unwrap();
        let source_path = directory.path().join("source.db");
        let target_path = directory.path().join("target.db");
        let source_path = source_path.to_str().unwrap();
        let target_path = target_path.to_str().unwrap();
        let key = VaultKey::generate().unwrap();
        let wrong_key = VaultKey::generate().unwrap();
        let source_credentials = EphemeralCredentialStore::new();
        let target_credentials = EphemeralCredentialStore::new();
        let mut source = HostStore::open_with_key(source_path, Some(&key))
            .await
            .unwrap();
        let vault = source.vault_id().clone();
        let source_secrets = VaultCredentialStore::new(&source_credentials, &vault);
        let target_secrets = VaultCredentialStore::new(&target_credentials, &vault);
        let identity_password = " Identity secret fixture ";
        let host_password = " Vault host password fixture ";
        let vnc_password = " VNC keychain password fixture ";
        let old_ref = source_secrets
            .store_unique("identity-password", identity_password)
            .unwrap();
        let mut identity =
            NewIdentity::new("Password login", "operator", AuthMethod::Password).unwrap();
        identity.password_secret_ref = Some(old_ref.clone());
        let identity = source.create_identity(&identity).await.unwrap();
        let rdp = SshDestination::new("desktop.example", "operator", 3389).unwrap();
        source
            .save_host_with_vault_password_and_journal_tx(
                None,
                "Desk",
                &rdp,
                None,
                &[],
                None,
                None,
                "rdp",
                Some(r#"{"vault_host_password":true,"domain":"FIXTURE"}"#),
                None,
                None,
                None,
                false,
                VaultHostPasswordEdit::Replace(&key, &SecretString::new(host_password.into())),
            )
            .await
            .unwrap();
        source
            .add_full(
                "Identity",
                &rdp,
                None,
                &[],
                None,
                None,
                "rdp",
                None,
                Some(identity),
            )
            .await
            .unwrap();
        let vnc = SshDestination::new("vnc.example", "operator", 5900).unwrap();
        let ref_vnc = source_secrets
            .store_unique("host-password", vnc_password)
            .unwrap();
        source
            .add_full(
                "VNC",
                &vnc,
                None,
                &[],
                None,
                None,
                "vnc",
                Some(&serde_json::json!({"host_secret_ref": ref_vnc}).to_string()),
                None,
            )
            .await
            .unwrap();

        let backup = source
            .export_credential_inventory(&key, &source_credentials)
            .await
            .unwrap();
        let text = serde_json::to_string(&backup).unwrap();
        for value in [
            identity_password,
            host_password,
            vnc_password,
            &old_ref,
            &ref_vnc,
        ] {
            assert!(!text.contains(value));
        }
        let backup: CredentialInventoryBackup = serde_json::from_str(&text).unwrap();
        let mut target = HostStore::open_with_key(target_path, Some(&key))
            .await
            .unwrap();
        assert!(target
            .restore_credential_inventory(&wrong_key, &target_credentials, &backup)
            .await
            .is_err());
        assert!(target.list().await.unwrap().is_empty());
        let mut rebound: CredentialInventoryBackup = serde_json::from_str(&text).unwrap();
        let cipher = VaultCipher::new(&key, &vault);
        let plaintext = cipher.decrypt_record(TAG, &rebound.envelope).unwrap();
        let mut payload: CredentialInventory = serde_json::from_slice(&plaintext).unwrap();
        let mut host_records = payload.credentials.hosts.iter_mut();
        let (_, first) = host_records.next().unwrap();
        let (_, second) = host_records.next().unwrap();
        std::mem::swap(first, second);
        rebound.envelope = cipher
            .encrypt_record(TAG, &serde_json::to_vec(&payload).unwrap())
            .unwrap();
        assert!(target
            .restore_credential_inventory(&key, &target_credentials, &rebound)
            .await
            .is_err());
        assert!(target.list().await.unwrap().is_empty());
        assert!(target.list_identities().await.unwrap().is_empty());
        assert!(target_secrets.resolve(&old_ref).unwrap().is_none());
        target
            .restore_credential_inventory(&key, &target_credentials, &backup)
            .await
            .unwrap();
        assert!(target
            .restore_credential_inventory(&key, &target_credentials, &backup)
            .await
            .is_err());

        let hosts = target.list().await.unwrap();
        for (name, expected) in [("Desk", host_password), ("VNC", vnc_password)] {
            let id = hosts.iter().find(|host| host.name == name).unwrap().id;
            let (_, password, source) = desktop::resolve_remote_desktop_auth_with_key(
                target_path,
                id,
                Some(LEGACY_LOCAL_VAULT_ID),
                Some(&key),
            )
            .await
            .unwrap();
            assert_eq!(password.as_deref(), Some(expected));
            assert_eq!(source, desktop::ResolvedAuthSource::HostSpecific);
        }
        let host = hosts.iter().find(|host| host.name == "Identity").unwrap();
        let resolved = desktop::resolve_protocol_auth(&target, host, &target_credentials)
            .await
            .unwrap();
        let identity = resolved.identity.unwrap();
        assert_eq!(
            identity.password_secret_ref.as_deref(),
            Some(crate::VAULT_IDENTITY_PASSWORD_MARKER)
        );
        assert_eq!(
            target
                .resolve_active_identity_password(identity.id, &identity.username, Some(&key))
                .await
                .unwrap()
                .expose_secret(),
            identity_password
        );
        assert!(target
            .export_vault("test-password", "fixture-device")
            .await
            .is_err());
    }

    #[tokio::test]
    async fn old_ssh_backup_restores_direct_and_identity_passwords_without_keychain() {
        use shellumi_core::ssh_password_handoff::receive_ssh_password;

        let dir = tempfile::tempdir().unwrap();
        let source_path = dir.path().join("ssh-source.db");
        let target_path = dir.path().join("ssh-target.db");
        let key = VaultKey::generate().unwrap();
        let source_credentials = EphemeralCredentialStore::new();
        let target_credentials = EphemeralCredentialStore::new();
        let mut source = HostStore::open_with_key(source_path.to_str().unwrap(), Some(&key))
            .await
            .unwrap();
        let vault = source.vault_id().clone();
        let from = VaultCredentialStore::new(&source_credentials, &vault);
        let receiver = VaultCredentialStore::new(&target_credentials, &vault);
        let other_id = shellumi_core::VaultId::new("different-vault").unwrap();
        let direct_password = " ssh direct fixture ";
        let identity_password = " ssh identity fixture ";
        let direct_ref = from.store_unique("host-password", direct_password).unwrap();
        let identity_ref = from
            .store_unique("identity-password", identity_password)
            .unwrap();
        let mut identity = NewIdentity::new("SSH login", "operator", AuthMethod::Password).unwrap();
        identity.password_secret_ref = Some(identity_ref.clone());
        let identity = source.create_identity(&identity).await.unwrap();
        let endpoint = SshDestination::new("lab.example", "operator", 2222).unwrap();
        for (name, reference, identity) in [
            ("Direct SSH", Some(direct_ref.as_str()), None),
            ("Shared identity", None, Some(identity)),
        ] {
            let config =
                reference.map(|value| serde_json::json!({"host_secret_ref": value}).to_string());
            source
                .add_full(
                    name,
                    &endpoint,
                    None,
                    &[],
                    None,
                    None,
                    "ssh",
                    config.as_deref(),
                    identity,
                )
                .await
                .unwrap();
        }

        let backup = source
            .export_credential_inventory(&key, &source_credentials)
            .await
            .unwrap();
        let serialized = serde_json::to_string(&backup).unwrap();
        let nested = VaultCipher::new(&key, &vault)
            .decrypt_record(TAG, &backup.envelope)
            .unwrap();
        let nested = std::str::from_utf8(&nested).unwrap();
        for value in [
            direct_password,
            identity_password,
            &direct_ref,
            &identity_ref,
        ] {
            assert!(!serialized.contains(value));
            assert!(!nested.contains(value));
        }
        let mut target = HostStore::open_with_key(target_path.to_str().unwrap(), Some(&key))
            .await
            .unwrap();

        // An authenticated file with the right ciphertext in the wrong role
        // must still roll back before releasing any host credentials.
        let mut wrong_role = backup.open(&vault, &key).unwrap();
        wrong_role.credentials.hosts = std::mem::take(&mut wrong_role.credentials.ssh_hosts);
        let wrong_role = CredentialInventoryBackup::seal(&vault, &key, wrong_role).unwrap();
        assert!(target
            .restore_credential_inventory(&key, &target_credentials, &wrong_role)
            .await
            .is_err());
        assert!(target.list().await.unwrap().is_empty());
        let backup = serde_json::from_str(&serialized).unwrap();
        target
            .restore_credential_inventory(&key, &target_credentials, &backup)
            .await
            .unwrap();

        for (name, old, expected) in [
            ("Direct SSH", &direct_ref, direct_password),
            ("Shared identity", &identity_ref, identity_password),
        ] {
            let host = target
                .list()
                .await
                .unwrap()
                .into_iter()
                .find(|host| host.name == name)
                .unwrap();
            let plan = desktop::resolve_ssh_for_saved_host(&target, &host, Some(&key))
                .await
                .unwrap();
            assert!(plan.uses_vault_password() && plan.password_ref.is_none());
            assert!(!plan
                .ssh_arguments
                .iter()
                .chain(&plan.sftp_arguments)
                .any(|arg| arg.contains(expected) || arg == old));
            assert!(plan
                .ssh_arguments
                .iter()
                .any(|arg| arg == "StrictHostKeyChecking=yes"));
            let handoff = plan
                .prepare_vault_password_handoff(std::time::Duration::from_secs(4))
                .unwrap()
                .unwrap();
            assert_eq!(
                receive_ssh_password(handoff.port(), handoff.helper_ticket())
                    .unwrap()
                    .expose_secret(),
                expected,
            );
            assert!(receiver.resolve(old).unwrap().is_none());
        }

        let mut foreign_identity =
            NewIdentity::new("Foreign", "operator", AuthMethod::Password).unwrap();
        let foreign_source = VaultCredentialStore::new(&source_credentials, &other_id);
        foreign_identity.password_secret_ref = Some(
            foreign_source
                .store_unique("identity-password", "scope fixture")
                .unwrap(),
        );
        source.create_identity(&foreign_identity).await.unwrap();
        assert!(source
            .export_credential_inventory(&key, &source_credentials)
            .await
            .is_err());
    }
}

#[cfg(test)]
mod winrm_backup_tests {
    use super::*;
    use shellumi_core::{EphemeralCredentialStore, SshDestination};

    #[tokio::test]
    async fn winrm_personal_password_round_trips_and_is_bound_to_the_saved_target() {
        let directory = tempfile::tempdir().unwrap();
        let source_path = directory.path().join("source.db");
        let target_path = directory.path().join("restored.db");
        let key = VaultKey::generate().unwrap();
        let mut source = HostStore::open_with_key(source_path.to_str().unwrap(), Some(&key))
            .await
            .unwrap();
        let destination =
            SshDestination::new("winrm.example.invalid", "DOMAIN\\operator", 5986).unwrap();
        let password = SecretString::new(" synthetic WinRM fixture ".into());
        let (id, _) = source
            .save_host_with_vault_password_and_journal_tx(
                None,
                "WinRM fixture",
                &destination,
                None,
                &[],
                None,
                None,
                "winrm",
                Some(r#"{"vault_host_password":true}"#),
                None,
                None,
                None,
                false,
                crate::VaultHostPasswordEdit::Replace(&key, &password),
            )
            .await
            .unwrap();
        let source_host = source.get_host(id).await.unwrap().unwrap();
        assert_eq!(
            source
                .resolve_vault_host_password(&source_host, Some(&key))
                .await
                .unwrap(),
            Some(password.clone())
        );
        let mut forged = source_host.clone();
        forged.destination =
            SshDestination::new("other.example.invalid", "DOMAIN\\operator", 5986).unwrap();
        assert!(source
            .resolve_vault_host_password(&forged, Some(&key))
            .await
            .is_err());
        let backup = source
            .export_credential_inventory(&key, &EphemeralCredentialStore::new())
            .await
            .unwrap();
        let mut restored = HostStore::open_with_key(target_path.to_str().unwrap(), Some(&key))
            .await
            .unwrap();
        restored
            .restore_credential_inventory(&key, &EphemeralCredentialStore::new(), &backup)
            .await
            .unwrap();
        let host = restored.list().await.unwrap().pop().unwrap();
        assert_eq!(host.destination, destination);
        assert_eq!(host.protocol(), shellumi_core::ConnectionProtocol::WinRm);
        assert_eq!(
            restored
                .resolve_vault_host_password(&host, Some(&key))
                .await
                .unwrap(),
            Some(password)
        );
    }
}
