//! Durable first-device setup for an explicitly selected new Server team vault.
//! The journal holds only a device-wrapped Server key, not a plaintext DEK.
use super::{
    enrollment_denied, enrollment_network_error, shared_credentials::owned_device,
    VerifiedRemoteVaultBinding,
};
use crate::{HostStore, StorageError};
use base64::{engine::general_purpose::STANDARD, Engine};
use serde::{Deserialize, Serialize};
use shellumi_core::{
    resolve_secret_from_ref,
    server::{
        initial_team_vault_key_preimage, keypair_from_pkcs8, open_device_key_envelope,
        sign_message, verify_device_signature, verify_x25519_keypair_correspondence,
        wrap_dek_for_recipient, InitializeTeamVaultKeyRequest, KeyEnvelopeResponse,
        ShellumiServerClient, VaultRecordFormat,
    },
    sync::HttpTransport,
    CredentialStore, SecretString, TeamRole, VaultCipher, VaultKey,
};
use uuid::Uuid;
use zeroize::Zeroizing;

const JOURNAL: &str = "server_owner_key_setup_v1";
const LIMIT: usize = 8192;

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Journal {
    server: Uuid,
    remote: Uuid,
    connection: String,
    owner: Uuid,
    prepared: Option<Prepared>,
    verified: bool,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Prepared {
    device: Uuid,
    request: InitializeTeamVaultKeyRequest,
}

fn denied(reason: &str) -> StorageError {
    tracing::warn!(reason, "Shared vault key setup could not be confirmed");
    enrollment_denied(reason)
}

async fn save(
    store: &HostStore,
    local_key: &VaultKey,
    journal: &Journal,
) -> Result<(), StorageError> {
    let bytes = Zeroizing::new(
        serde_json::to_vec(journal).map_err(|_| denied("Cannot serialize shared vault setup"))?,
    );
    let encrypted =
        VaultCipher::new(local_key, store.vault_id()).encrypt_record(JOURNAL, &bytes)?;
    let row = serde_json::to_string(&encrypted)
        .map_err(|_| denied("Cannot protect shared vault setup journal"))?;
    if row.len() > LIMIT {
        return Err(denied("Shared vault setup journal exceeds its size limit"));
    }
    store.save_encrypted_vault_directory(JOURNAL, &row).await
}

async fn load(store: &HostStore, local_key: &VaultKey) -> Result<Option<Journal>, StorageError> {
    let Some(row) = store.get_encrypted_vault_directory(JOURNAL).await? else {
        return Ok(None);
    };
    if row.len() > LIMIT {
        return Err(denied("Shared vault setup journal exceeds its size limit"));
    }
    let encrypted = serde_json::from_str(&row)
        .map_err(|_| denied("Invalid protected shared vault setup journal"))?;
    let bytes =
        VaultCipher::new(local_key, store.vault_id()).decrypt_record(JOURNAL, &encrypted)?;
    serde_json::from_slice(&bytes)
        .map(Some)
        .map_err(|_| denied("Invalid shared vault setup journal"))
}

/// Legacy inventory editors cannot write into an owner-created shared cache.
pub(crate) async fn require_legacy_inventory_writable(
    store: &HostStore,
) -> Result<(), StorageError> {
    if store
        .get_encrypted_vault_directory(JOURNAL)
        .await?
        .is_some()
        || store
            .get_encrypted_vault_directory("fenced_inventory_member_cache_v1")
            .await?
            .is_some()
        || store
            .get_vault_sync_state(store.vault_id().as_str())
            .await?
            .is_some_and(|state| state.status == "fenced_inventory_v1")
    {
        return Err(denied(
            "Use the shared inventory editor under Synchronization for this vault",
        ));
    }
    Ok(())
}

/// Record explicit consent and the exact newly created remote vault before enrollment.
/// Existing vaults must not be staged through name-based matching or discovery.
pub async fn stage_new_owner_key_setup<T: HttpTransport>(
    registry: &HostStore,
    store: &HostStore,
    binding: &VerifiedRemoteVaultBinding,
    local_key: &VaultKey,
    client: &ShellumiServerClient<T>,
) -> Result<(), StorageError> {
    let _guard = store.lock_device_journal(".owner-key-setup.lock")?;
    registry.verify_device_registry(binding).await?;
    store.verify_device_cache(binding)?;
    if registry.is_vault_locked(store.vault_id().as_str()).await? {
        return Err(denied("Unlock the local shared vault cache before setup"));
    }
    let caps = client
        .require_shared_team_setup()
        .map_err(enrollment_network_error)?;
    let owner = binding.authenticate(store, client)?;
    binding.verify_membership(client, owner, Some(TeamRole::Owner))?;
    let remote = client
        .get_vault(binding.remote_vault_id())
        .map_err(enrollment_network_error)?;
    if caps.server_instance_id != binding.verified_server_instance()?
        || remote.vault_id != binding.remote_vault_id()
        || remote.owner_id != owner
        || remote.role != "owner"
        || remote.vault_type != "team"
        || remote.record_format != VaultRecordFormat::StableGroupGraphV1
        || remote.active_key_epoch != 1
        || remote.server_sequence != 0
        || load(store, local_key).await?.is_some()
    {
        return Err(denied(
            "Only the explicitly created empty owner vault can be initialized",
        ));
    }
    save(
        store,
        local_key,
        &Journal {
            server: caps.server_instance_id,
            remote: remote.vault_id,
            owner,
            connection: binding.server_connection_id().into(),
            prepared: None,
            verified: false,
        },
    )
    .await?;
    tracing::debug!(vault_id = %remote.vault_id, "Staged first-device shared vault setup");
    Ok(())
}

fn protected_key(
    credentials: &dyn CredentialStore,
    reference: Option<&str>,
) -> Result<SecretString, StorageError> {
    let protected = reference
        .filter(|key| key.starts_with("keychain://"))
        .ok_or_else(|| denied("Protected enrolled device key is unavailable"))?;
    resolve_secret_from_ref(credentials, protected)
        .map_err(|_| denied("Protected enrolled device key could not be read"))?
        .ok_or_else(|| denied("Protected enrolled device key is unavailable"))
}

fn same_envelope(row: &KeyEnvelopeResponse, vault: Uuid, planned: &Prepared) -> bool {
    row.vault_id == vault
        && row.epoch == 1
        && row.recipient_device_id == planned.device
        && row.sender_device_id == planned.device
        && row.wrapped_dek == planned.request.wrapped_dek
        && row.key_agreement_ephemeral_pk.as_deref()
            == Some(planned.request.ephemeral_public_key.as_str())
}

fn verify_local_wrap(
    planned: &Prepared,
    vault: Uuid,
    agreement: &SecretString,
) -> Result<(), StorageError> {
    open_device_key_envelope(
        &planned.request.wrapped_dek,
        &planned.request.ephemeral_public_key,
        agreement.expose_secret(),
        vault,
        1,
    )
    .map(|_| ())
    .map_err(|_| denied("This device cannot open the protected shared vault key"))
}

fn submit_prepared<T: HttpTransport>(
    client: &ShellumiServerClient<T>,
    vault: Uuid,
    planned: &Prepared,
    agreement: &SecretString,
) -> Result<(), StorageError> {
    verify_local_wrap(planned, vault, agreement)?;
    let before = client
        .list_initial_team_key_envelopes(vault)
        .map_err(enrollment_network_error)?;
    match before.envelopes.as_slice() {
        [existing] if same_envelope(existing, vault, planned) => return Ok(()),
        [] => (),
        _ => {
            return Err(denied(
                "The server already has a different initial shared vault key",
            ))
        }
    }
    client
        .initialize_team_vault_key(vault, &planned.request)
        .map_err(enrollment_network_error)?;
    let after = client
        .list_initial_team_key_envelopes(vault)
        .map_err(enrollment_network_error)?;
    if !matches!(after.envelopes.as_slice(), [saved] if same_envelope(saved, vault, planned)) {
        return Err(denied(
            "The server did not return the exact enrolled device key envelope",
        ));
    }
    Ok(())
}

/// Resume only a durable locally staged owner operation. Reopen and match the
/// exact wrap before claiming success. A lost acknowledgement never generates a
/// replacement for the prepared device.
pub async fn resume_owner_key_setup<T: HttpTransport>(
    registry: &HostStore,
    store: &HostStore,
    binding: &VerifiedRemoteVaultBinding,
    local_key: &VaultKey,
    client: &ShellumiServerClient<T>,
    credentials: &dyn CredentialStore,
) -> Result<bool, StorageError> {
    if store
        .get_encrypted_vault_directory(JOURNAL)
        .await?
        .is_none()
    {
        return Ok(false);
    }
    let _guard = store.lock_device_journal(".owner-key-setup.lock")?;
    let Some(mut journal) = load(store, local_key).await? else {
        return Ok(false);
    };
    if journal.verified {
        return Ok(false);
    }
    registry.verify_device_registry(binding).await?;
    store.verify_device_cache(binding)?;
    if registry.is_vault_locked(store.vault_id().as_str()).await? {
        return Err(denied("Unlock the local shared vault cache before setup"));
    }
    let caps = client
        .require_shared_team_setup()
        .map_err(enrollment_network_error)?;
    let owner = binding.authenticate(store, client)?;
    binding.verify_membership(client, owner, Some(TeamRole::Owner))?;
    let vault = binding.remote_vault_id();
    let current = client.get_vault(vault).map_err(enrollment_network_error)?;
    if journal.server != caps.server_instance_id
        || caps.server_instance_id != binding.verified_server_instance()?
        || journal.remote != vault
        || journal.owner != owner
        || journal.connection != binding.server_connection_id()
        || current.vault_id != vault
        || current.owner_id != owner
        || current.role != "owner"
        || current.record_format != VaultRecordFormat::StableGroupGraphV1
        || current.vault_type != "team"
        || current.active_key_epoch != 1
        || (journal.prepared.is_none() && current.server_sequence != 0)
    {
        return Err(denied("Shared vault setup authority changed"));
    }
    let record = registry
        .get_vault_server_connection(binding.server_connection_id())
        .await?
        .ok_or_else(|| denied("The shared vault connection is missing"))?;
    let device = record
        .device_id
        .as_deref()
        .and_then(|id| Uuid::parse_str(id).ok())
        .filter(|id| !id.is_nil() && client.device_id() == Some(*id))
        .ok_or_else(|| denied("The registered owner device is not authenticated"))?;
    if journal
        .prepared
        .as_ref()
        .is_some_and(|planned| planned.device != device)
    {
        return Err(denied("The original shared vault setup device has changed"));
    }
    let devices = client.list_devices().map_err(enrollment_network_error)?;
    let enrolled = owned_device(&devices, owner, device)?;
    let agreement = protected_key(credentials, record.device_agreement_key.as_deref())?;
    verify_x25519_keypair_correspondence(agreement.expose_secret(), &enrolled.agreement_public_key)
        .map_err(|_| denied("Agreement key does not match the registered device"))?;

    if journal.prepared.is_none() {
        let private = protected_key(credentials, record.device_signing_key.as_deref())?;
        let pkcs8 = Zeroizing::new(
            STANDARD
                .decode(private.expose_secret())
                .map_err(|_| denied("Invalid protected device signing key"))?,
        );
        let signing = keypair_from_pkcs8(&pkcs8)
            .map_err(|_| denied("Invalid protected device signing key"))?;
        let dek = VaultKey::generate()?;
        let (wrapped_dek, ephemeral_public_key) =
            wrap_dek_for_recipient(dek.expose_bytes(), &enrolled.agreement_public_key, vault, 1)
                .map_err(|_| denied("Could not wrap the shared vault key for this device"))?;
        let preimage =
            initial_team_vault_key_preimage(vault, device, &wrapped_dek, &ephemeral_public_key)
                .map_err(|_| denied("Could not bind the new shared vault key wrap"))?;
        journal.prepared = Some(Prepared {
            device,
            request: InitializeTeamVaultKeyRequest {
                wrapped_dek,
                ephemeral_public_key,
                device_signature: sign_message(&signing, &preimage),
            },
        });
        save(store, local_key, &journal).await?;
    }
    let planned = journal
        .prepared
        .as_ref()
        .ok_or_else(|| denied("Missing prepared owner key"))?;
    let preimage = initial_team_vault_key_preimage(
        vault,
        device,
        &planned.request.wrapped_dek,
        &planned.request.ephemeral_public_key,
    )
    .map_err(|_| denied("Invalid prepared owner key envelope scope"))?;
    verify_device_signature(
        &enrolled.signing_public_key,
        &preimage,
        &planned.request.device_signature,
    )
    .map_err(|_| denied("Signing key does not match the registered device"))?;
    submit_prepared(client, vault, planned, &agreement)?;
    registry.verify_device_registry(binding).await?;
    if binding.authenticate(store, client)? != owner {
        return Err(denied("Owner account changed during key setup"));
    }
    binding.verify_membership(client, owner, Some(TeamRole::Owner))?;
    if registry
        .get_vault_server_connection(binding.server_connection_id())
        .await?
        .is_none_or(|latest| {
            latest.device_id != record.device_id
                || latest.device_agreement_key != record.device_agreement_key
                || latest.device_signing_key != record.device_signing_key
        })
    {
        return Err(denied(
            "The verified device changed during shared vault setup",
        ));
    }
    journal.verified = true;
    journal.prepared = None;
    save(store, local_key, &journal).await?;
    tracing::info!(vault_id = %vault, "Verified initial shared vault key setup");
    Ok(true)
}

#[cfg(test)]
mod tests {
    use super::*;
    use shellumi_core::{
        server::{generate_device_ed25519_keypair, generate_device_x25519_keypair},
        sync::{HttpRequest, HttpResponse, SyncError},
    };
    use std::sync::{Arc, Mutex};

    #[derive(Default)]
    struct RelayState {
        accepted: Option<InitializeTeamVaultKeyRequest>,
        writes: usize,
        tamper: bool,
    }

    #[derive(Clone, Default)]
    struct Relay(Arc<Mutex<RelayState>>);

    impl HttpTransport for Relay {
        fn send(&self, req: HttpRequest) -> Result<HttpResponse, SyncError> {
            assert!(req
                .headers
                .iter()
                .any(|(name, value)| name == "X-Shellumi-Record-Format"
                    && value == "stable_group_graph_v1"));
            let device = req
                .headers
                .iter()
                .find(|(name, _)| name == "X-Device-Id")
                .unwrap()
                .1
                .parse::<Uuid>()
                .unwrap();
            let vault = req
                .url
                .split("/vaults/")
                .nth(1)
                .unwrap()
                .split('/')
                .next()
                .unwrap()
                .parse::<Uuid>()
                .unwrap();
            let mut state = self.0.lock().unwrap();
            if req.method == "POST" {
                assert!(req.url.ends_with("/keys/initialize"));
                state.writes += 1;
                state.accepted = Some(serde_json::from_slice(&req.body).unwrap());
                // Simulate committing just before the response was lost.
                return Err(SyncError::Network("fixture lost acknowledgement".into()));
            }
            assert!(req.url.ends_with("/keys/envelopes?epoch=1"));
            let envelopes = state.accepted.as_ref().map(|row| serde_json::json!({
                "vault_id": vault, "epoch": 1, "recipient_device_id": device,
                "sender_device_id": if state.tamper { Uuid::nil() } else { device },
                "wrapped_dek": row.wrapped_dek, "key_agreement_ephemeral_pk": row.ephemeral_public_key,
                "created_at": 0,
            })).into_iter().collect::<Vec<_>>();
            Ok(HttpResponse::new(
                200,
                serde_json::to_vec(&serde_json::json!({"envelopes":envelopes})).unwrap(),
            ))
        }
    }

    #[tokio::test]
    async fn owner_wrap_restarts_from_encrypted_journal_without_replacement() {
        let temp = tempfile::tempdir().unwrap();
        let path = temp.path().join("owner-fixture.db");
        let path = path.to_str().unwrap();
        let local_key = VaultKey::generate().unwrap();
        let vault = Uuid::new_v4();
        let device = Uuid::new_v4();
        let (private, public) = generate_device_x25519_keypair().unwrap();
        let agreement = SecretString::new(STANDARD.encode(private.as_ref()));
        let (signing, pk) = generate_device_ed25519_keypair().unwrap();
        let (wrapped_dek, ephemeral_public_key) =
            wrap_dek_for_recipient(&[88u8; 32], &public, vault, 1).unwrap();
        let preimage =
            initial_team_vault_key_preimage(vault, device, &wrapped_dek, &ephemeral_public_key)
                .unwrap();
        let device_signature = sign_message(&signing, &preimage);
        verify_device_signature(&pk, &preimage, &device_signature).unwrap();
        let other = initial_team_vault_key_preimage(
            Uuid::new_v4(),
            device,
            &wrapped_dek,
            &ephemeral_public_key,
        )
        .unwrap();
        assert!(verify_device_signature(&pk, &other, &device_signature).is_err());
        let plan = Journal {
            server: Uuid::new_v4(),
            remote: vault,
            owner: Uuid::new_v4(),
            connection: "fixture".into(),
            verified: false,
            prepared: Some(Prepared {
                device,
                request: InitializeTeamVaultKeyRequest {
                    wrapped_dek,
                    ephemeral_public_key,
                    device_signature,
                },
            }),
        };

        let relay = Relay::default();
        let mut client =
            ShellumiServerClient::with_transport("https://fixture.invalid", relay.clone());
        client.set_token("fixture-token");
        client.set_device_id(device);
        let store = HostStore::open_with_key(path, Some(&local_key))
            .await
            .unwrap();
        save(&store, &local_key, &plan).await.unwrap();
        assert!(require_legacy_inventory_writable(&store).await.is_err());
        let raw = store
            .get_encrypted_vault_directory(JOURNAL)
            .await
            .unwrap()
            .unwrap();
        let before = plan.prepared.as_ref().unwrap();
        assert!(!raw.contains(&before.request.wrapped_dek));
        assert!(submit_prepared(&client, vault, before, &agreement).is_err());
        drop(store);

        let reopened = HostStore::open_with_key(path, Some(&local_key))
            .await
            .unwrap();
        assert!(load(&reopened, &VaultKey::generate().unwrap())
            .await
            .is_err());
        let recovered = load(&reopened, &local_key)
            .await
            .unwrap()
            .unwrap()
            .prepared
            .unwrap();
        assert!(recovered.request == before.request);
        assert!(submit_prepared(&client, vault, &recovered, &agreement).is_ok());
        relay.0.lock().unwrap().tamper = true;
        assert!(submit_prepared(&client, vault, &recovered, &agreement).is_err());
        assert_eq!(relay.0.lock().unwrap().writes, 1);
    }
}
