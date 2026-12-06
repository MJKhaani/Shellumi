//! Device-scoped key delivery for an explicitly approved stable team member.
use super::{
    enrollment_denied,
    shared_credentials::{owned_device, resolve_fenced_vault_access},
    VerifiedRemoteVaultBinding,
};
use crate::{HostStore, StorageError};
use base64::{engine::general_purpose::STANDARD, Engine};
use serde::{Deserialize, Serialize};
use shellumi_core::{
    server::{
        compute_key_fingerprint, keypair_from_pkcs8, sign_message, team_member_key_preimage,
        validate_x25519_agreement_public_key, verify_device_signature, wrap_dek_for_recipient,
        ShellumiServerClient, TeamMemberEnvelopeRequest, VaultRecordFormat,
        STABLE_TEAM_MEMBER_KEY_CAPABILITY,
    },
    sync::HttpTransport,
    CredentialStore, VaultCipher, VaultKey,
};
use std::collections::HashSet;
use uuid::Uuid;
use zeroize::Zeroizing;

#[derive(Clone, PartialEq, Eq)]
pub struct MemberKeyRecipient {
    pub user_id: Uuid,
    pub device_id: Uuid,
    pub device_name: String,
    pub fingerprint: String,
    agreement_public_key: String,
    vault_id: Uuid,
    epoch: u32,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Journal {
    server: Uuid,
    sender: Uuid,
    recipient_user: Uuid,
    recipient_public_key: String,
    request: TeamMemberEnvelopeRequest,
}

fn deny(reason: &str) -> StorageError {
    tracing::warn!(reason, "Shared member key delivery did not complete");
    enrollment_denied(reason)
}

async fn verify_manager<T: HttpTransport>(
    registry: &HostStore,
    cache: &HostStore,
    binding: &VerifiedRemoteVaultBinding,
    client: &ShellumiServerClient<T>,
    credentials: &dyn CredentialStore,
) -> Result<super::shared_credentials::FencedVaultAccess, StorageError> {
    if registry.is_vault_locked(binding.local_vault_id()).await? {
        return Err(deny("Unlock the shared vault before managing member keys"));
    }
    let caps = client
        .require_shared_team_setup()
        .map_err(|_| deny("A compatible HTTPS Server is required for shared team keys"))?;
    if !caps
        .supported_features
        .iter()
        .any(|feature| feature == STABLE_TEAM_MEMBER_KEY_CAPABILITY)
        || caps.server_instance_id != binding.verified_server_instance()?
    {
        return Err(deny(
            "This bound Server does not support safe shared member key delivery",
        ));
    }
    let access = resolve_fenced_vault_access(registry, cache, binding, client, credentials).await?;
    let current = client
        .get_vault(access.vault_id())
        .map_err(|_| deny("The selected team vault could not be verified"))?;
    if !access.role().can_manage_members()
        || current.vault_id != access.vault_id()
        || current.vault_type != "team"
        || current.record_format != VaultRecordFormat::StableGroupGraphV1
        || current.active_key_epoch != access.epoch()
        || current.role.parse::<shellumi_core::TeamRole>().ok() != Some(access.role())
    {
        return Err(deny(
            "Only an authorized team vault owner or administrator can deliver keys",
        ));
    }
    Ok(access)
}

fn list_choices<T: HttpTransport>(
    client: &ShellumiServerClient<T>,
    vault: Uuid,
    epoch: u32,
) -> Result<Vec<MemberKeyRecipient>, StorageError> {
    let roster = client
        .list_recipient_devices(vault)
        .map_err(|_| deny("Unable to list currently authorized member devices"))?;
    if roster.vault_id != vault || roster.devices.len() > 1024 {
        return Err(deny("Invalid or oversized member device list"));
    }
    let mut seen = HashSet::new();
    let mut choices = Vec::new();
    for device in roster.devices {
        if device.device_id.is_nil() || device.user_id.is_nil() || !seen.insert(device.device_id) {
            return Err(deny(
                "The member device list contains invalid or duplicate devices",
            ));
        }
        if Some(device.device_id) == client.device_id() {
            continue;
        }
        validate_x25519_agreement_public_key(&device.agreement_public_key)
            .map_err(|_| deny("The recipient agreement key is not valid"))?;
        let fingerprint = compute_key_fingerprint(&device.agreement_public_key)
            .map_err(|_| deny("Could not compute the recipient device fingerprint"))?;
        choices.push(MemberKeyRecipient {
            user_id: device.user_id,
            device_id: device.device_id,
            device_name: device
                .device_name
                .chars()
                .filter(|c| !c.is_control())
                .take(80)
                .collect(),
            fingerprint,
            agreement_public_key: device.agreement_public_key,
            vault_id: vault,
            epoch,
        });
    }
    Ok(choices)
}

pub async fn list_member_key_recipients<T: HttpTransport>(
    registry: &HostStore,
    cache: &HostStore,
    binding: &VerifiedRemoteVaultBinding,
    client: &ShellumiServerClient<T>,
    credentials: &dyn CredentialStore,
) -> Result<Vec<MemberKeyRecipient>, StorageError> {
    let access = verify_manager(registry, cache, binding, client, credentials).await?;
    list_choices(client, access.vault_id(), access.epoch())
}

#[allow(clippy::too_many_arguments)]
pub async fn deliver_member_key<T: HttpTransport>(
    registry: &HostStore,
    cache: &HostStore,
    binding: &VerifiedRemoteVaultBinding,
    client: &ShellumiServerClient<T>,
    credentials: &dyn CredentialStore,
    local_key: &VaultKey,
    approved: &MemberKeyRecipient,
    is_current: impl Fn() -> bool,
) -> Result<(), StorageError> {
    let _guard = cache.lock_device_journal(".member-key-delivery.lock")?;
    let access = verify_manager(registry, cache, binding, client, credentials).await?;
    let vault = access.vault_id();
    let epoch = access.epoch();
    if !list_choices(client, vault, epoch)?.contains(approved) || !is_current() {
        return Err(deny(
            "The approved recipient device or vault key epoch has changed",
        ));
    }
    let sender = client
        .device_id()
        .ok_or_else(|| deny("The sending device is not enrolled"))?;
    let sender_user = binding.authenticate(cache, client)?;
    let devices = client
        .list_devices()
        .map_err(|_| deny("Unable to verify the sending device"))?;
    let own = owned_device(&devices, sender_user, sender)?;
    let connection = registry
        .get_vault_server_connection(binding.server_connection_id())
        .await?
        .ok_or_else(|| deny("The bound Server connection is missing"))?;
    let server = binding.verified_server_instance()?;
    let journal_tag = format!(
        "server-member-key-delivery-v1:{vault}:{epoch}:{}",
        approved.device_id
    );
    let cipher = VaultCipher::new(local_key, cache.vault_id());
    let pending = if let Some(raw) = cache.get_encrypted_vault_directory(&journal_tag).await? {
        if raw.len() > 8192 {
            return Err(deny("The protected pending key delivery is oversized"));
        }
        let envelope =
            serde_json::from_str(&raw).map_err(|_| deny("Invalid pending key delivery"))?;
        let bytes = cipher.decrypt_record(&journal_tag, &envelope)?;
        serde_json::from_slice::<Journal>(&bytes)
            .map_err(|_| deny("Invalid pending key delivery"))?
    } else {
        let reference = connection
            .device_signing_key
            .as_deref()
            .filter(|r| r.starts_with("keychain://"))
            .ok_or_else(|| deny("The protected device signing key is unavailable"))?;
        let secret = shellumi_core::resolve_secret_from_ref(credentials, reference)
            .map_err(|_| deny("Unable to open the protected device signing key"))?
            .ok_or_else(|| deny("The protected device signing key is missing"))?;
        let pkcs8 = Zeroizing::new(
            STANDARD
                .decode(secret.expose_secret().trim())
                .map_err(|_| deny("Invalid protected device signing key"))?,
        );
        let signing =
            keypair_from_pkcs8(&pkcs8).map_err(|_| deny("Invalid protected device signing key"))?;
        let (wrapped_dek, ephemeral_public_key) =
            wrap_dek_for_recipient(access.key(), &approved.agreement_public_key, vault, epoch)
                .map_err(|_| {
                    deny("Unable to encrypt the current team vault key for this device")
                })?;
        let preimage = team_member_key_preimage(
            vault,
            epoch,
            sender,
            approved.device_id,
            &wrapped_dek,
            &ephemeral_public_key,
        )
        .map_err(|_| deny("Invalid member key signature scope"))?;
        let device_signature = sign_message(&signing, &preimage);
        verify_device_signature(&own.signing_public_key, &preimage, &device_signature)
            .map_err(|_| deny("The signing key does not match the current sending device"))?;

        let pending = Journal {
            server,
            sender,
            recipient_user: approved.user_id,
            recipient_public_key: approved.agreement_public_key.clone(),
            request: TeamMemberEnvelopeRequest {
                epoch,
                recipient_device_id: approved.device_id,
                wrapped_dek,
                ephemeral_public_key,
                device_signature,
            },
        };
        let bytes = Zeroizing::new(
            serde_json::to_vec(&pending)
                .map_err(|_| deny("Unable to encode pending key delivery"))?,
        );
        let envelope = cipher.encrypt_record(&journal_tag, &bytes)?;
        let raw = serde_json::to_string(&envelope)
            .map_err(|_| deny("Unable to protect pending key delivery"))?;
        cache
            .save_encrypted_vault_directory(&journal_tag, &raw)
            .await?;
        pending
    };
    if pending.server != server
        || pending.sender != sender
        || pending.recipient_user != approved.user_id
        || pending.recipient_public_key != approved.agreement_public_key
        || pending.request.epoch != epoch
        || pending.request.recipient_device_id != approved.device_id
    {
        return Err(deny(
            "The pending key delivery belongs to a different authorization",
        ));
    }
    let preimage = team_member_key_preimage(
        vault,
        epoch,
        sender,
        approved.device_id,
        &pending.request.wrapped_dek,
        &pending.request.ephemeral_public_key,
    )
    .map_err(|_| deny("Invalid member key signature scope"))?;
    verify_device_signature(
        &own.signing_public_key,
        &preimage,
        &pending.request.device_signature,
    )
    .map_err(|_| deny("The signing key does not match the current sending device"))?;
    registry.verify_device_registry(binding).await?;
    if registry.is_vault_locked(binding.local_vault_id()).await? || !is_current() {
        return Err(deny("The active vault changed before member key delivery"));
    }
    // The Server transaction repeats role, sender-wrap, recipient membership and epoch checks.
    client.publish_team_member_envelope(vault, &pending.request)
        .map_err(|_| deny("Member key delivery was not confirmed. Retry the same device after verifying its fingerprint."))?;
    // Keep only the encrypted signed witness so a repeat sends the exact same request.
    tracing::info!(vault_id = %vault, epoch, "Server acknowledged member device key delivery");
    Ok(())
}

pub(super) const JOINED_CACHE_MARKER: &str = "fenced_inventory_member_cache_v1";

/// Mark an explicitly joined cache so legacy local editors cannot bypass fenced writes.
pub async fn mark_joined_team_cache<T: HttpTransport>(
    registry: &HostStore,
    cache: &HostStore,
    binding: &VerifiedRemoteVaultBinding,
    client: &ShellumiServerClient<T>,
    local_key: &VaultKey,
) -> Result<(), StorageError> {
    registry.verify_device_registry(binding).await?;
    cache.verify_device_cache(binding)?;
    client
        .require_shared_team_setup()
        .map_err(|_| deny("Incompatible Server for joined team vault"))?;
    let user = binding.authenticate(cache, client)?;
    let role = binding.verify_membership(client, user, None)?;
    let current = client
        .get_vault(binding.remote_vault_id())
        .map_err(|_| deny("Cannot verify the joined team vault"))?;
    if current.vault_id != binding.remote_vault_id()
        || current.vault_type != "team"
        || current.record_format != VaultRecordFormat::StableGroupGraphV1
        || current.role.parse::<shellumi_core::TeamRole>().ok() != Some(role)
    {
        return Err(deny("Cannot verify the scope of the joined team vault"));
    }
    let cipher = VaultCipher::new(local_key, cache.vault_id());
    let envelope = cipher.encrypt_record(JOINED_CACHE_MARKER, current.vault_id.as_bytes())?;
    let encoded = serde_json::to_string(&envelope)
        .map_err(|_| deny("Cannot protect the joined team cache marker"))?;
    cache
        .save_encrypted_vault_directory(JOINED_CACHE_MARKER, &encoded)
        .await?;
    tracing::debug!("Registered fenced member vault cache");
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use shellumi_core::{
        server::{
            generate_device_x25519_keypair, RecipientDeviceResponse, RecipientDevicesResponse,
        },
        sync::{HttpRequest, HttpResponse, SyncError},
    };

    struct RecipientFixture(RecipientDevicesResponse);
    impl HttpTransport for RecipientFixture {
        fn send(&self, req: HttpRequest) -> Result<HttpResponse, SyncError> {
            assert_eq!(req.method, "GET");
            assert!(req.url.ends_with("/recipient-devices"));
            Ok(HttpResponse::new(200, serde_json::to_vec(&self.0).unwrap()))
        }
    }

    #[test]
    fn member_approval_rejects_wrong_vault_duplicate_devices_and_changed_key() {
        let vault = Uuid::new_v4();
        let user = Uuid::new_v4();
        let id = Uuid::new_v4();
        let (_, first) = generate_device_x25519_keypair().unwrap();
        let (_, second) = generate_device_x25519_keypair().unwrap();
        let row = |key: String| RecipientDeviceResponse {
            device_id: id,
            user_id: user,
            device_name: "fixture".into(),
            key_fingerprint: "do not trust a supplied fingerprint".into(),
            agreement_public_key: key,
        };
        let client = |vault_id, devices| {
            ShellumiServerClient::with_transport(
                "https://fixture.invalid",
                RecipientFixture(RecipientDevicesResponse { vault_id, devices }),
            )
        };
        let original = list_choices(&client(vault, vec![row(first.clone())]), vault, 1).unwrap();
        assert_eq!(
            original[0].fingerprint,
            compute_key_fingerprint(&first).unwrap()
        );
        let updated = list_choices(&client(vault, vec![row(second)]), vault, 1).unwrap();
        assert!(!updated.contains(&original[0]));
        assert!(list_choices(&client(Uuid::new_v4(), vec![row(first.clone())]), vault, 1).is_err());
        assert!(list_choices(
            &client(vault, vec![row(first.clone()), row(first)]),
            vault,
            1
        )
        .is_err());
    }
}
