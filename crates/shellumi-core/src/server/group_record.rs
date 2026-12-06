//! Group records for immutable `stable_group_graph_v1` vaults.
use super::SyncChangeItem;
use crate::{
    group_sync::PortableGroup,
    sync::{generate_nonce, open_payload, seal_payload, EncryptedEnvelope, SyncError},
};
use base64::{engine::general_purpose::STANDARD, Engine};
use uuid::Uuid;

pub const GROUP_ENTITY_TYPE: &str = "group_graph_v1";

fn record_aad(vault: Uuid, epoch: u32, id: Uuid) -> Result<String, SyncError> {
    if vault.is_nil() || epoch == 0 || id.is_nil() {
        return Err(invalid());
    }
    Ok(format!(
        "shellumi:server:stable_group_graph_v1:{vault}:{epoch}:{GROUP_ENTITY_TYPE}:{id}"
    ))
}

fn invalid() -> SyncError {
    SyncError::Api("Invalid stable Server group record".into())
}

/// Seal an immutable group ID under the current verified Server epoch key.
pub fn seal(
    vault: Uuid,
    epoch: u32,
    key: &[u8; 32],
    group: &PortableGroup,
) -> Result<EncryptedEnvelope, SyncError> {
    let associated_data = record_aad(vault, epoch, group.id)?;
    let plaintext = serde_json::to_vec(group).map_err(|_| invalid())?;
    let nonce = generate_nonce()?;
    let ciphertext = seal_payload(key, &nonce, &plaintext, associated_data.as_bytes())?;
    Ok(EncryptedEnvelope {
        format_version: 1,
        suite: "aes256gcm_dek_v1".into(),
        key_epoch: epoch,
        nonce: STANDARD.encode(nonce),
        ciphertext: STANDARD.encode(ciphertext),
        associated_data,
        ..Default::default()
    })
}

/// Authenticate the envelope before returning a live group. The enclosing
/// authenticated feed is responsible for transport authorization of tombstones.
pub fn open(
    vault: Uuid,
    epoch: u32,
    key: &[u8; 32],
    change: &SyncChangeItem,
) -> Result<(Uuid, Option<PortableGroup>), SyncError> {
    if change.entity_type != GROUP_ENTITY_TYPE || change.revision == 0 {
        return Err(invalid());
    }
    let id = Uuid::parse_str(&change.object_id).map_err(|_| invalid())?;
    let aad = record_aad(vault, epoch, id)?;
    if change.object_id != id.to_string() {
        return Err(invalid());
    }
    let envelope = match (change.deleted, &change.encrypted_envelope) {
        (true, None) => return Ok((id, None)),
        (false, Some(envelope)) => envelope,
        _ => return Err(invalid()),
    };
    if envelope.associated_data != aad
        || envelope.format_version != 1
        || envelope.suite != "aes256gcm_dek_v1"
        || !envelope.salt.is_empty()
        || envelope.kdf_iterations != 0
        || envelope.argon2_m_cost.is_some()
        || envelope.argon2_p_cost.is_some()
        || envelope.argon2_t_cost.is_some()
        || envelope.key_epoch != epoch
    {
        return Err(invalid());
    }
    let nonce = STANDARD
        .decode(&envelope.nonce)
        .map_err(|_| invalid())?
        .try_into()
        .map_err(|_| SyncError::InvalidNonceLength)?;
    let ciphertext = STANDARD
        .decode(&envelope.ciphertext)
        .map_err(|_| invalid())?;
    let plaintext = open_payload(key, &nonce, &ciphertext, aad.as_bytes())?;
    let group: PortableGroup = serde_json::from_slice(&plaintext).map_err(|_| invalid())?;
    if group.id != id {
        return Err(invalid());
    }
    Ok((id, Some(group)))
}
