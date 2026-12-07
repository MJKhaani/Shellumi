//! Scoped access to the current E2EE key of an explicitly fenced remote vault.

use super::{enrollment_denied, enrollment_network_error, VerifiedRemoteVaultBinding};
use crate::{HostStore, SavedHost, StorageError};
use ring::hmac;
use shellumi_core::server::{
    open_device_key_envelope, verify_x25519_keypair_correspondence, DeviceResponse,
    KeyEnvelopeResponse, ShellumiServerClient, VaultRecordFormat,
    VAULT_RECORD_FORMAT_FENCE_CAPABILITY,
};
use shellumi_core::sync::HttpTransport;
use shellumi_core::{
    CredentialStore, EncryptedEnvelope, SecretString, TeamRole, VaultCipher, VaultId, VaultKey,
};
use uuid::Uuid;

/// A short-lived, checked key for one authenticated sync operation. Do not persist
/// it, use it as a local database key, or reuse it after device or epoch changes.
pub struct FencedVaultAccess {
    vault_id: Uuid,
    epoch: u32,
    role: TeamRole,
    key: VaultKey,
    local_vault_id: String,
    cache_path: Option<std::path::PathBuf>,
}

impl FencedVaultAccess {
    pub fn vault_id(&self) -> Uuid {
        self.vault_id
    }

    pub fn epoch(&self) -> u32 {
        self.epoch
    }

    pub fn role(&self) -> TeamRole {
        self.role
    }

    pub fn key(&self) -> &[u8; 32] {
        self.key.expose_bytes()
    }

    pub(super) fn matches_cache(&self, cache: &HostStore) -> Result<bool, StorageError> {
        Ok(cache.vault_id().as_str() == self.local_vault_id
            && cache.canonical_database_path()? == self.cache_path)
    }

    #[cfg(test)]
    pub(super) fn test_authority(
        cache: &HostStore,
        vault_id: Uuid,
        epoch: u32,
        role: TeamRole,
    ) -> Self {
        Self {
            vault_id,
            epoch,
            role,
            key: VaultKey::from_bytes([71; 32]),
            local_vault_id: cache.vault_id().as_str().to_owned(),
            cache_path: cache.canonical_database_path().unwrap(),
        }
    }
}

pub(super) fn owned_device(
    devices: &[DeviceResponse],
    user: Uuid,
    device: Uuid,
) -> Result<&DeviceResponse, StorageError> {
    let mut candidates = devices
        .iter()
        .filter(|candidate| candidate.device_id == device);
    let selected = candidates
        .next()
        .filter(|candidate| candidate.user_id == user && candidate.revoked_at.is_none());
    match (selected, candidates.next()) {
        (Some(device), None) => Ok(device),
        _ => Err(enrollment_denied(
            "The registered device is missing, revoked, or belongs to another account",
        )),
    }
}

fn epoch_envelope(
    envelopes: &[KeyEnvelopeResponse],
    vault: Uuid,
    device: Uuid,
    epoch: u32,
) -> Result<&KeyEnvelopeResponse, StorageError> {
    let mut matches = envelopes.iter().filter(|item| item.epoch == epoch);
    let selected = matches.next().filter(|item| {
        item.vault_id == vault
            && item.recipient_device_id == device
            && !item.sender_device_id.is_nil()
            && item.key_agreement_ephemeral_pk.is_some()
    });
    match (selected, matches.next()) {
        (Some(envelope), None) => Ok(envelope),
        _ => Err(enrollment_denied(
            "This device does not have one valid current vault key envelope",
        )),
    }
}

/// Resolves authority and unwraps the current key from the live server. The
/// registry must still match the cache and configured device. No passphrase,
/// cached account role, or prior epoch is used as fallback.
pub async fn resolve_fenced_vault_access<T: HttpTransport>(
    registry: &HostStore,
    cache: &HostStore,
    binding: &VerifiedRemoteVaultBinding,
    client: &ShellumiServerClient<T>,
    credentials: &dyn CredentialStore,
) -> Result<FencedVaultAccess, StorageError> {
    registry.verify_device_registry(binding).await?;
    cache.verify_device_cache(binding)?;
    let user = binding.authenticate(cache, client)?;
    let role = binding.verify_membership(client, user, None)?;
    let conn = registry
        .get_vault_server_connection(binding.server_connection_id())
        .await?
        .ok_or_else(|| enrollment_denied("The server connection no longer exists"))?;
    let device = conn
        .device_id
        .as_deref()
        .and_then(|id| Uuid::parse_str(id).ok())
        .filter(|id| !id.is_nil() && client.device_id() == Some(*id))
        .ok_or_else(|| {
            enrollment_denied("The server session is not using the registered device")
        })?;
    let caps = client.capabilities().map_err(enrollment_network_error)?;
    if caps.server_instance_id != binding.verified_server_instance()?
        || caps.min_protocol_version > 1
        || caps.protocol_version < 1
        || !caps
            .supported_features
            .iter()
            .any(|name| name == VAULT_RECORD_FORMAT_FENCE_CAPABILITY)
    {
        return Err(enrollment_denied(
            "The bound server does not support fenced vault records",
        ));
    }
    let remote_id = binding.remote_vault_id();
    let remote = client
        .get_vault(remote_id)
        .map_err(enrollment_network_error)?;
    if remote.vault_id != remote_id
        || !matches!(remote.vault_type.as_str(), "team" | "personal")
        || remote.record_format != VaultRecordFormat::StableGroupGraphV1
        || remote.active_key_epoch == 0
        || remote.role.parse::<TeamRole>().ok() != Some(role)
    {
        return Err(enrollment_denied(
            "Remote vault format, epoch, or membership changed",
        ));
    }
    let devices = client.list_devices().map_err(enrollment_network_error)?;
    let own = owned_device(&devices, user, device)?;
    let agreement_ref = conn
        .device_agreement_key
        .as_deref()
        .filter(|value| value.starts_with("keychain://"))
        .ok_or_else(|| enrollment_denied("The device agreement key is not protected"))?;
    let agreement = shellumi_core::resolve_secret_from_ref(credentials, agreement_ref)
        .map_err(|_| enrollment_denied("The protected device agreement key cannot be read"))?
        .ok_or_else(|| enrollment_denied("The protected device agreement key is missing"))?;
    verify_x25519_keypair_correspondence(agreement.expose_secret(), &own.agreement_public_key)
        .map_err(|_| {
            enrollment_denied("The device agreement key does not match the registered device")
        })?;
    let envelopes = client
        .list_key_envelopes(remote_id)
        .map_err(enrollment_network_error)?;
    let envelope = epoch_envelope(
        &envelopes.envelopes,
        remote_id,
        device,
        remote.active_key_epoch,
    )?;
    let ephemeral = envelope
        .key_agreement_ephemeral_pk
        .as_deref()
        .ok_or_else(|| enrollment_denied("The current vault key envelope is incomplete"))?;
    let key = open_device_key_envelope(
        &envelope.wrapped_dek,
        ephemeral,
        agreement.expose_secret(),
        remote_id,
        remote.active_key_epoch,
    )
    .map_err(|_| {
        enrollment_denied("The registered device could not open the current vault key envelope")
    })?;
    tracing::debug!(vault_id = %remote_id, epoch = remote.active_key_epoch, "Opened current fenced vault key");
    Ok(FencedVaultAccess {
        vault_id: remote_id,
        epoch: remote.active_key_epoch,
        role,
        key: VaultKey::from_bytes(*key),
        local_vault_id: binding.local_vault_id().to_owned(),
        cache_path: cache.canonical_database_path()?,
    })
}

const MAX_SHARED_PASSWORD_BYTES: usize = 4096;

fn password_error(reason: &str) -> StorageError {
    tracing::warn!(reason, "Shared vault host password rejected");
    StorageError::InvalidCollaboration(shellumi_core::CollaborationError::Unauthorized(
        reason.into(),
    ))
}

fn validated_password(value: &str) -> Result<(), StorageError> {
    if value.is_empty()
        || value.len() > MAX_SHARED_PASSWORD_BYTES
        || value.contains(['\0', '\r', '\n'])
    {
        return Err(password_error(
            "The shared password is empty, too large, or contains an unsupported character",
        ));
    }
    Ok(())
}

fn host_password_tag(
    access: &FencedVaultAccess,
    host_sync_id: Uuid,
    host: &SavedHost,
) -> Result<String, StorageError> {
    if host_sync_id.is_nil()
        || host.auth_dependency_unresolved
        || host.identity_id.is_some()
        || !matches!(host.protocol.as_str(), "ssh" | "rdp" | "vnc")
        || (host.protocol != "vnc" && matches!(host.destination.username(), "" | "-"))
    {
        return Err(password_error(
            "The connection is not eligible for a dedicated shared host password",
        ));
    }
    let domain = if host.protocol == "rdp" {
        host.protocol_config
            .as_deref()
            .map(serde_json::from_str::<serde_json::Value>)
            .transpose()
            .map_err(|_| password_error("The remote desktop host configuration is invalid"))?
            .and_then(|value| {
                value
                    .get("domain")
                    .and_then(|domain| domain.as_str().map(str::to_owned))
            })
    } else {
        None
    };
    let binding = serde_json::to_vec(&(
        "shellumi-server-shared-host-password-v1",
        access.vault_id,
        access.epoch,
        host_sync_id,
        &host.protocol,
        host.destination.host(),
        host.destination.port().get(),
        host.destination.username(),
        domain,
    ))
    .map_err(|_| password_error("Could not bind the shared password to the saved connection"))?;
    let root_key = hmac::Key::new(hmac::HMAC_SHA256, access.key());
    let binding_key = hmac::sign(&root_key, b"shellumi-server-host-password-binding-key-v1");
    let binding_key = hmac::Key::new(hmac::HMAC_SHA256, binding_key.as_ref());
    let authenticated_binding = hmac::sign(&binding_key, &binding);
    // AAD is transmitted alongside ciphertext. A keyed tag binds connection
    // fields without publishing the hostname, username or Windows domain.
    Ok(format!(
        "server-shared-host-password:v1:{}:{}",
        host_sync_id,
        hex::encode(authenticated_binding.as_ref())
    ))
}

impl FencedVaultAccess {
    /// Seals a manually provided, intentionally shared host password, not a device
    /// reference or arbitrary identity. Use this as a field on the matching
    /// authenticated stable host record, never in the legacy record format.
    pub fn seal_shared_host_password(
        &self,
        host_sync_id: Uuid,
        host: &SavedHost,
        password: &SecretString,
    ) -> Result<EncryptedEnvelope, StorageError> {
        if !self.role.can_edit_records() {
            return Err(password_error(
                "This member cannot edit shared vault records",
            ));
        }
        validated_password(password.expose_secret())?;
        let vault = VaultId::new(self.vault_id.to_string())
            .map_err(|_| password_error("Invalid remote vault identity"))?;
        let tag = host_password_tag(self, host_sync_id, host)?;
        VaultCipher::new(&self.key, &vault)
            .with_key_epoch(self.epoch)
            .encrypt_record(&tag, password.expose_secret().as_bytes())
            .map_err(|_| password_error("Could not seal the shared host password"))
    }

    /// Connection adapter for a synchronized, authenticated host record.
    /// Reloads the selected host and verifies its stable ID inside the same cache
    /// before opening credentials. A changed destination or stale record fails.
    pub async fn resolve_shared_host_connection_password(
        &self,
        cache: &HostStore,
        selected_host_id: i64,
        imported_host_id: Uuid,
        password: &EncryptedEnvelope,
    ) -> Result<SecretString, StorageError> {
        if cache.vault_id().as_str() != self.local_vault_id
            || cache.canonical_database_path()? != self.cache_path
        {
            return Err(password_error(
                "The selected host belongs to a different vault cache",
            ));
        }
        let sync_id = imported_host_id.to_string();
        let host = cache
            .get_host_with_sync_id(selected_host_id, Some(&sync_id))
            .await?
            .ok_or_else(|| {
                password_error("The selected shared host no longer matches the authorized record")
            })?;
        self.open_shared_host_password(imported_host_id, &host, password)
    }

    /// Opens a password for a matching live connection target; no local keychain
    /// password, different protocol, previous epoch, or other vault is a fallback.
    pub fn open_shared_host_password(
        &self,
        host_sync_id: Uuid,
        host: &SavedHost,
        password: &EncryptedEnvelope,
    ) -> Result<SecretString, StorageError> {
        if password.key_epoch != self.epoch
            || password.format_version != 1
            || password.suite != "aes256gcm_dek_v1"
            || !password.salt.is_empty()
            || password.kdf_iterations != 0
            || password.argon2_m_cost.is_some()
            || password.argon2_t_cost.is_some()
            || password.argon2_p_cost.is_some()
            || password.ciphertext.len() > (MAX_SHARED_PASSWORD_BYTES + 16).div_ceil(3) * 4
        {
            return Err(password_error(
                "The shared password record uses an invalid envelope or key epoch",
            ));
        }
        let vault = VaultId::new(self.vault_id.to_string())
            .map_err(|_| password_error("Invalid remote vault identity"))?;
        let tag = host_password_tag(self, host_sync_id, host)?;
        let raw = VaultCipher::new(&self.key, &vault)
            .with_key_epoch(self.epoch)
            .decrypt_record(&tag, password)
            .map_err(|_| {
                password_error("Could not authenticate the shared password for this connection")
            })?;
        let value = std::str::from_utf8(&raw)
            .map_err(|_| password_error("The shared password is not valid UTF-8"))?;
        validated_password(value)?;
        Ok(SecretString::new(value.to_owned()))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn authorization_requires_one_active_owned_device() {
        let user = Uuid::new_v4();
        let id = Uuid::new_v4();
        let device = DeviceResponse {
            user_id: user,
            device_id: id,
            created_at: 0,
            last_seen_at: None,
            revoked_at: None,
            device_name: String::new(),
            signing_public_key: String::new(),
            agreement_public_key: String::new(),
        };
        assert!(owned_device(std::slice::from_ref(&device), user, id).is_ok());
        assert!(owned_device(std::slice::from_ref(&device), Uuid::new_v4(), id).is_err());
        assert!(owned_device(&[device.clone(), device.clone()], user, id).is_err());
        assert!(owned_device(
            &[DeviceResponse {
                revoked_at: Some(1),
                ..device
            }],
            user,
            id
        )
        .is_err());
    }

    #[test]
    fn authorization_rejects_stale_misdirected_and_duplicate_envelopes() {
        let vault = Uuid::new_v4();
        let id = Uuid::new_v4();
        let envelope = KeyEnvelopeResponse {
            vault_id: vault,
            recipient_device_id: id,
            sender_device_id: Uuid::new_v4(),
            epoch: 4,
            key_agreement_ephemeral_pk: Some("test".into()),
            wrapped_dek: String::new(),
            created_at: 0,
        };
        let single = std::slice::from_ref(&envelope);
        assert!(epoch_envelope(single, vault, id, 4).is_ok());
        assert!(epoch_envelope(single, vault, id, 5).is_err());
        assert!(epoch_envelope(single, Uuid::new_v4(), id, 4).is_err());
        assert!(epoch_envelope(single, vault, Uuid::new_v4(), 4).is_err());
        assert!(epoch_envelope(&[envelope.clone(), envelope], vault, id, 4).is_err());
    }

    #[test]
    fn a_viewer_can_open_but_not_replace_an_explicit_shared_password() {
        let mut access = FencedVaultAccess {
            vault_id: Uuid::new_v4(),
            epoch: 2,
            role: TeamRole::Editor,
            key: VaultKey::from_bytes([27; 32]),
            local_vault_id: "testing".into(),
            cache_path: None,
        };
        let host_id = Uuid::new_v4();
        let password = SecretString::new("example-testing-password".into());
        let mut host = SavedHost {
            id: 5,
            name: "Example".into(),
            destination: shellumi_core::SshDestination::new("desktop.example.com", "testing", 3389)
                .unwrap(),
            group_name: None,
            tags: Vec::new(),
            jump_host: None,
            startup_snippet_id: None,
            protocol: "rdp".into(),
            protocol_config: Some(r#"{"domain":"EXAMPLE"}"#.into()),
            identity_id: None,
            auth_dependency_unresolved: false,
            unresolved_identity_name: None,
        };
        let sealed = access
            .seal_shared_host_password(host_id, &host, &password)
            .unwrap();
        assert!(!sealed.associated_data.contains("desktop.example.com"));
        assert!(!sealed.associated_data.contains("EXAMPLE"));
        assert!(!serde_json::to_string(&sealed)
            .unwrap()
            .contains(password.expose_secret()));
        access.role = TeamRole::Viewer;
        assert!(access
            .seal_shared_host_password(host_id, &host, &password)
            .is_err());
        assert_eq!(
            access
                .open_shared_host_password(host_id, &host, &sealed)
                .unwrap()
                .expose_secret(),
            password.expose_secret()
        );
        assert!(access
            .open_shared_host_password(Uuid::new_v4(), &host, &sealed)
            .is_err());
        host.protocol_config = Some(r#"{"domain":"NOT-EXAMPLE"}"#.into());
        assert!(access
            .open_shared_host_password(host_id, &host, &sealed)
            .is_err());
        host.protocol_config = Some(r#"{"domain":"EXAMPLE"}"#.into());
        let mut retagged = sealed;
        access.epoch += 1;
        retagged.key_epoch += 1;
        assert!(access
            .open_shared_host_password(host_id, &host, &retagged)
            .is_err());
    }
}
