//! Typed editing of the bounded fenced inventory. Pending signed writes are
//! encrypted with the local cache key before the first network submission.
use super::{projection, *};
use crate::server_sync::shared_credentials::owned_device;
use base64::{engine::general_purpose::STANDARD, Engine};
use shellumi_core::server::{
    canonical_mutation_preimage_bytes, compute_ciphertext_digest, keypair_from_pkcs8, sign_message,
    verify_device_signature, CommitBatchRequest, CommitBatchResponse, MutationItem,
};
use shellumi_core::TeamRole;
use zeroize::Zeroizing;

const OUTBOX: &str = "fenced_inventory_authoring_pending_v1";
const OUTBOX_LIMIT: usize = 128 * 1024;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum EditorRecordKind {
    Group,
    PasswordIdentity,
    RdpHost,
}

impl EditorRecordKind {
    fn entity(self) -> &'static str {
        match self {
            Self::Group => group_record::GROUP_ENTITY_TYPE,
            Self::PasswordIdentity => IDENTITY,
            Self::RdpHost => HOST,
        }
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct EditorGroup {
    pub id: Uuid,
    pub revision: u64,
    pub name: String,
    pub parent: Option<Uuid>,
    pub windows_identity: Option<Uuid>,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct EditorIdentity {
    pub id: Uuid,
    pub revision: u64,
    pub name: String,
    pub username: String,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct EditorHost {
    pub id: Uuid,
    pub revision: u64,
    pub name: String,
    pub hostname: String,
    pub username: String,
    pub port: u16,
    pub windows_domain: Option<String>,
    pub group: Option<Uuid>,
    pub identity: Option<Uuid>,
    pub has_direct_password: bool,
}

#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct SharedEditorSnapshot {
    pub can_edit: bool,
    pub groups: Vec<EditorGroup>,
    pub identities: Vec<EditorIdentity>,
    pub hosts: Vec<EditorHost>,
}

/// Passwords only enter this short-lived worker input as newly supplied values.
/// Passing None when editing an existing account retains its bound credential.
pub enum SharedInventoryEdit {
    Group {
        id: Uuid,
        revision: u64,
        name: String,
        parent: Option<Uuid>,
        windows_identity: Option<Uuid>,
    },
    PasswordIdentity {
        id: Uuid,
        revision: u64,
        name: String,
        username: String,
        password: Option<SecretString>,
    },
    RdpHost {
        id: Uuid,
        revision: u64,
        name: String,
        hostname: String,
        username: String,
        port: u16,
        windows_domain: Option<String>,
        group: Option<Uuid>,
        identity: Option<Uuid>,
        password: Option<SecretString>,
    },
    Delete {
        kind: EditorRecordKind,
        id: Uuid,
        revision: u64,
    },
}

impl SharedInventoryEdit {
    fn target(&self) -> (EditorRecordKind, Uuid, u64, bool) {
        match self {
            Self::Group { id, revision, .. } => (EditorRecordKind::Group, *id, *revision, false),
            Self::PasswordIdentity { id, revision, .. } => {
                (EditorRecordKind::PasswordIdentity, *id, *revision, false)
            }
            Self::RdpHost { id, revision, .. } => {
                (EditorRecordKind::RdpHost, *id, *revision, false)
            }
            Self::Delete { kind, id, revision } => (*kind, *id, *revision, true),
        }
    }
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct PendingEdit {
    server: Uuid,
    user: Uuid,
    device: Uuid,
    base: u64,
    body: CommitBatchRequest,
}

struct WriterAuthority {
    server: Uuid,
    user: Uuid,
    device: Uuid,
    public_key: String,
    signing_ref: String,
}

async fn authorize_writer<T: HttpTransport>(
    registry: &HostStore,
    store: &HostStore,
    binding: &VerifiedRemoteVaultBinding,
    client: &ShellumiServerClient<T>,
) -> Result<WriterAuthority, StorageError> {
    let caps = client
        .require_shared_team_setup()
        .map_err(enrollment_network_error)?;
    if caps.server_instance_id != binding.verified_server_instance()?
        || registry.is_vault_locked(store.vault_id().as_str()).await?
    {
        return Err(reject(
            "The shared vault connection has changed or is locked",
        ));
    }
    let user = binding.authenticate(store, client)?;
    let role = binding.verify_membership(client, user, None)?;
    if !role.can_edit_records() {
        return Err(reject("This member cannot edit shared vault records"));
    }
    let record = registry
        .get_vault_server_connection(binding.server_connection_id())
        .await?
        .ok_or_else(|| reject("The shared writer connection is missing"))?;
    let device = record
        .device_id
        .as_deref()
        .and_then(|id| Uuid::parse_str(id).ok())
        .filter(|id| !id.is_nil() && client.device_id() == Some(*id))
        .ok_or_else(|| reject("The writer is not using the enrolled device"))?;
    let devices = client.list_devices().map_err(enrollment_network_error)?;
    let device_row = owned_device(&devices, user, device)?;
    let signing_ref = record
        .device_signing_key
        .filter(|reference| reference.starts_with("keychain://"))
        .ok_or_else(|| reject("The enrolled writing key is unavailable"))?;
    Ok(WriterAuthority {
        server: caps.server_instance_id,
        user,
        device,
        public_key: device_row.signing_public_key.clone(),
        signing_ref,
    })
}

fn snapshot(
    cache: &Cache,
    access: &FencedVaultAccess,
    can_edit: bool,
) -> Result<SharedEditorSnapshot, StorageError> {
    let mut state = SharedEditorSnapshot {
        can_edit,
        ..Default::default()
    };
    for row in cache.winners.values() {
        let revision = row.revision;
        match decode_live(access, row, false)? {
            Some(Live::Group(group)) => state.groups.push(EditorGroup {
                id: group.id,
                revision,
                name: group.name,
                parent: group.parent_id,
                windows_identity: group
                    .windows_identity_sync_id
                    .as_deref()
                    .map(Uuid::parse_str)
                    .transpose()
                    .map_err(|_| reject("Invalid Windows identity reference"))?,
            }),
            Some(Live::Identity(identity)) => state.identities.push(EditorIdentity {
                id: identity.id,
                revision,
                name: identity.name,
                username: identity.username,
            }),
            Some(Live::Host(host)) if host.protocol == "rdp" => state.hosts.push(EditorHost {
                id: host.id,
                revision,
                name: host.name,
                hostname: host.hostname,
                username: if host.username == "-" {
                    String::new()
                } else {
                    host.username
                },
                port: host.port,
                windows_domain: host.windows_domain,
                group: host.group,
                identity: host.identity,
                has_direct_password: host.password.is_some(),
            }),
            _ => (),
        }
    }
    state.groups.sort_by(|a, b| a.name.cmp(&b.name));
    state.identities.sort_by(|a, b| a.name.cmp(&b.name));
    state.hosts.sort_by(|a, b| a.name.cmp(&b.name));
    Ok(state)
}

fn candidate(
    store: &HostStore,
    cache: &mut Cache,
    access: &FencedVaultAccess,
    device: Uuid,
    edit: SharedInventoryEdit,
) -> Result<SyncChangeItem, StorageError> {
    let (kind, id, revision, deleted) = edit.target();
    let entity = kind.entity();
    let id_string = id.to_string();
    let previous = cache.winners.get(&format!("{entity}:{id}"));
    if id.is_nil()
        || cache.sequence >= i64::MAX as u64
        || (revision == 0
            && (deleted || cache.winners.values().any(|row| row.object_id == id_string)))
        || (revision != 0 && previous.is_none_or(|row| row.deleted || row.revision != revision))
    {
        return Err(reject(
            "This shared entry changed. Refresh before editing it again.",
        ));
    }
    let old = previous
        .map(|row| decode_live(access, row, false))
        .transpose()?
        .flatten();
    if matches!(old, Some(Live::Host(ref host)) if host.protocol != "rdp") {
        return Err(reject("This editor can only change shared RDP hosts"));
    }
    let next = revision
        .checked_add(1)
        .ok_or_else(|| reject("Shared revision limit reached"))?;
    let envelope = match edit {
        SharedInventoryEdit::Group {
            name,
            parent,
            windows_identity,
            ..
        } => {
            if !valid_label(&name) {
                return Err(reject("Enter a valid group name"));
            }
            let previous = match old {
                Some(Live::Group(value)) => Some(value),
                _ => None,
            };
            let group = PortableGroup {
                id,
                name: name.trim().into(),
                parent_id: parent,
                windows_identity_sync_id: windows_identity.map(|value| value.to_string()),
                default_username: previous
                    .as_ref()
                    .and_then(|value| value.default_username.clone()),
                default_port: previous.as_ref().and_then(|value| value.default_port),
                tags: previous
                    .as_ref()
                    .map(|value| value.tags.clone())
                    .unwrap_or_default(),
                ssh_identity_sync_id: previous.and_then(|value| value.ssh_identity_sync_id),
            };
            Some(group_record::seal(
                access.vault_id(),
                access.epoch(),
                access.key(),
                &group,
            )?)
        }
        SharedInventoryEdit::PasswordIdentity {
            name,
            username,
            password,
            ..
        } => {
            let name = name.trim();
            let username = username.trim();
            if let Some(password) = password {
                Some(seal_password_identity(
                    access, id, name, username, &password, next,
                )?)
            } else {
                let Some(Live::Identity(mut previous)) = old else {
                    return Err(reject("Enter a password for the new shared identity"));
                };
                if previous.username != username || !valid_identity_login(id, name, username) {
                    return Err(reject(
                        "Enter a new password when changing the shared login",
                    ));
                }
                previous.name = name.into();
                Some(seal_record(access, IDENTITY, id, next, &previous)?)
            }
        }
        SharedInventoryEdit::RdpHost {
            name,
            hostname,
            username,
            port,
            windows_domain,
            group,
            identity,
            password,
            ..
        } => {
            if password.is_some() && identity.is_some() {
                return Err(reject(
                    "Use either a shared identity or a dedicated host password",
                ));
            }
            let mut host = SharedHost {
                id,
                name: name.trim().into(),
                hostname: hostname.trim().into(),
                username: username.trim().into(),
                port,
                protocol: "rdp".into(),
                windows_domain,
                group,
                identity,
                password: None,
            };
            if let Some(password) = password {
                host.password = Some(access.seal_shared_host_password(
                    id,
                    &host.as_saved_host()?,
                    &password,
                )?);
            } else if host.identity.is_none() {
                if let Some(Live::Host(previous)) = old {
                    host.password = previous.password;
                }
            }
            if host.password.is_none() && host.username.is_empty() {
                // The connection projection substitutes the chosen Windows identity.
                host.username = "-".into();
            }
            Some(seal_host(access, &host, next)?)
        }
        SharedInventoryEdit::Delete { .. } => None,
    };
    let row = SyncChangeItem {
        sequence: cache.sequence + 1,
        object_id: id_string,
        entity_type: entity.into(),
        revision: next,
        deleted,
        author_device_id: device,
        encrypted_envelope: envelope,
        updated_at: current_timestamp(),
    };
    cache.apply(access, row.clone())?;
    cache.validate_graph(access)?;
    for winner in cache.winners.values() {
        if matches!(decode_live(access, winner, false)?, Some(Live::Host(ref host)) if host.protocol == "rdp")
            && projection::select(store, cache, access, id_of(winner)?)?.is_none()
        {
            return Err(reject("A shared RDP host needs a dedicated password or a Windows identity with the matching username"));
        }
    }
    Ok(row)
}

fn mutation_preimage(vault: Uuid, mutation: &MutationItem) -> Vec<u8> {
    canonical_mutation_preimage_bytes(
        vault,
        &mutation.object_id,
        &mutation.entity_type,
        mutation.expected_revision,
        mutation.deleted,
        mutation.key_epoch,
        mutation.device_counter,
        &compute_ciphertext_digest(mutation.encrypted_envelope.as_ref()),
    )
}

async fn existing_outbox(
    store: &HostStore,
    key: &VaultKey,
) -> Result<Option<PendingEdit>, StorageError> {
    let Some(raw) = store.get_encrypted_vault_directory(OUTBOX).await? else {
        return Ok(None);
    };
    if raw.len() > OUTBOX_LIMIT {
        return Err(reject("Shared edit journal is too large"));
    }
    let envelope =
        serde_json::from_str(&raw).map_err(|_| reject("Invalid encrypted shared edit journal"))?;
    let bytes = VaultCipher::new(key, store.vault_id()).decrypt_record(OUTBOX, &envelope)?;
    serde_json::from_slice(&bytes)
        .map(Some)
        .map_err(|_| reject("Invalid pending shared edit"))
}

async fn persist_outbox(
    store: &HostStore,
    key: &VaultKey,
    edit: &PendingEdit,
) -> Result<(), StorageError> {
    let envelope =
        VaultCipher::new(key, store.vault_id()).encrypt_record(OUTBOX, &encode(edit)?)?;
    let raw = serde_json::to_string(&envelope)
        .map_err(|_| reject("Cannot protect pending shared edit"))?;
    if raw.len() > OUTBOX_LIMIT {
        return Err(reject("Pending shared edit exceeds the journal limit"));
    }
    store.save_encrypted_vault_directory(OUTBOX, &raw).await
}

async fn clear_outbox(store: &HostStore) -> Result<(), StorageError> {
    store
        .connection
        .execute("DELETE FROM vault_directories WHERE id = ?1", (OUTBOX,))
        .await?;
    Ok(())
}

fn expected_sequence(edit: &PendingEdit) -> Result<u64, StorageError> {
    edit.base
        .checked_add(1)
        .filter(|sequence| *sequence <= i64::MAX as u64)
        .ok_or_else(|| reject("Invalid pending shared edit sequence"))
}

fn validate_ack(edit: &PendingEdit, ack: &CommitBatchResponse) -> Result<(), StorageError> {
    let next = expected_sequence(edit)?;
    let expected = &edit.body.mutations[0];
    if ack.vault_id != edit.body.vault_id
        || ack.commit_sequence != next
        || ack.next_cursor != format!("seq:{next}")
        || !matches!(ack.applied.as_slice(), [only]
            if only.object_id == expected.object_id
            && Some(only.assigned_revision) == expected.expected_revision.checked_add(1)
            && only.server_sequence == next
            && only.deleted == expected.deleted)
    {
        return Err(reject(
            "Could not verify the exact shared edit acknowledgement",
        ));
    }
    Ok(())
}

fn feed_matches(edit: &PendingEdit, row: &SyncChangeItem) -> bool {
    let expected = &edit.body.mutations[0];
    Some(row.sequence) == edit.base.checked_add(1)
        && row.author_device_id == edit.device
        && row.object_id == expected.object_id
        && row.entity_type == expected.entity_type
        && Some(row.revision) == expected.expected_revision.checked_add(1)
        && row.deleted == expected.deleted
        && row.encrypted_envelope == expected.encrypted_envelope
}

async fn flush_outbox<T: HttpTransport>(
    store: &mut HostStore,
    client: &ShellumiServerClient<T>,
    access: &FencedVaultAccess,
    writer: &WriterAuthority,
    current: VaultResponse,
    edit: &PendingEdit,
) -> Result<VaultResponse, StorageError> {
    let next = expected_sequence(edit)?;
    let [only] = edit.body.mutations.as_slice() else {
        return Err(reject("Invalid pending shared edit batch"));
    };
    let vault = access.vault_id();
    if edit.server != writer.server
        || edit.user != writer.user
        || edit.device != writer.device
        || edit.body.vault_id != vault
        || edit.body.protocol_version != 1
        || edit.body.base_cursor.as_deref() != Some(format!("seq:{}", edit.base).as_str())
        || only.key_epoch != access.epoch()
        || only.device_counter != next
        || current.server_sequence < edit.base
    {
        return Err(reject(
            "The pending edit belongs to a different vault, device, or key epoch",
        ));
    }
    verify_device_signature(
        &writer.public_key,
        &mutation_preimage(vault, only),
        &only.device_signature,
    )
    .map_err(|_| reject("Cannot authenticate the pending shared edit"))?;
    let remote = if current.server_sequence == edit.base {
        let ack = client
            .commit_for_vault(&current, &edit.body)
            .map_err(enrollment_network_error)?;
        validate_ack(edit, &ack)?;
        remote_metadata(client, access)?
    } else {
        current
    };
    if remote.server_sequence < next {
        return Err(reject(
            "The shared edit has not appeared in the server change feed",
        ));
    }
    let cursor = format!("seq:{}", edit.base);
    let page = client
        .fetch_changes_for_vault(&remote, Some(edit.base), Some(&cursor), Some(1))
        .map_err(enrollment_network_error)?;
    if page.vault_id != vault
        || page.next_cursor != format!("seq:{next}")
        || page.latest_sequence < remote.server_sequence
        || page.has_more != (next < page.latest_sequence)
        || !matches!(page.records.as_slice(), [only] if only.sequence == next)
    {
        return Err(reject(
            "Could not verify the pending edit against the shared change feed",
        ));
    }
    let matched = feed_matches(edit, &page.records[0]);
    pull(store, client, &remote, access).await?;
    clear_outbox(store).await?;
    if !matched {
        return Err(reject(
            "Someone else edited the vault first. Refresh and reapply your change.",
        ));
    }
    tracing::debug!(vault_id = %vault, sequence = next, "Verified and retired pending shared edit");
    Ok(remote)
}

fn remote_metadata<T: HttpTransport>(
    client: &ShellumiServerClient<T>,
    access: &FencedVaultAccess,
) -> Result<VaultResponse, StorageError> {
    let remote = client
        .get_vault(access.vault_id())
        .map_err(enrollment_network_error)?;
    if remote.vault_id != access.vault_id()
        || remote.active_key_epoch != access.epoch()
        || remote.record_format != VaultRecordFormat::StableGroupGraphV1
        || remote.vault_type != "team"
        || remote.role.parse::<TeamRole>().ok() != Some(access.role())
    {
        return Err(reject(
            "The shared vault role, record format, or key epoch changed",
        ));
    }
    Ok(remote)
}

async fn refresh<T: HttpTransport>(
    registry: &HostStore,
    store: &mut HostStore,
    binding: &VerifiedRemoteVaultBinding,
    client: &ShellumiServerClient<T>,
    credentials: &dyn CredentialStore,
    local_key: &VaultKey,
) -> Result<(FencedVaultAccess, VaultResponse, Cache), StorageError> {
    let access = resolve_fenced_vault_access(registry, store, binding, client, credentials).await?;
    let mut remote = remote_metadata(client, &access)?;
    if let Some(edit) = existing_outbox(store, local_key).await? {
        let writer = authorize_writer(registry, store, binding, client).await?;
        remote = flush_outbox(store, client, &access, &writer, remote, &edit).await?;
    } else {
        pull(store, client, &remote, &access).await?;
    }
    let cache = projection::read_cache(store, &remote, &access).await?;
    Ok((access, remote, cache))
}

/// Refresh with exact authentication and no plaintext returned to the editor.
pub async fn load_shared_editor<T: HttpTransport>(
    registry: &HostStore,
    store: &mut HostStore,
    binding: &VerifiedRemoteVaultBinding,
    client: &ShellumiServerClient<T>,
    credentials: &dyn CredentialStore,
    local_key: &VaultKey,
) -> Result<SharedEditorSnapshot, StorageError> {
    let _guard = store.lock_device_journal(".shared-editor.lock")?;
    let (access, _, cache) =
        refresh(registry, store, binding, client, credentials, local_key).await?;
    let can_edit = access.role().can_edit_records() && client.require_shared_team_setup().is_ok();
    snapshot(&cache, &access, can_edit)
}

/// Validate the candidate graph at an exact head and commit one typed edit.
pub async fn save_shared_edit<T: HttpTransport>(
    registry: &HostStore,
    store: &mut HostStore,
    binding: &VerifiedRemoteVaultBinding,
    client: &ShellumiServerClient<T>,
    credentials: &dyn CredentialStore,
    local_key: &VaultKey,
    edit: SharedInventoryEdit,
) -> Result<SharedEditorSnapshot, StorageError> {
    let _guard = store.lock_device_journal(".shared-editor.lock")?;
    let (access, remote, mut cache) =
        refresh(registry, store, binding, client, credentials, local_key).await?;
    let writer = authorize_writer(registry, store, binding, client).await?;
    if !access.role().can_edit_records() {
        return Err(reject("This member cannot edit shared vault records"));
    }
    let base = cache.sequence;
    let next = candidate(store, &mut cache, &access, writer.device, edit)?;
    let secret = shellumi_core::resolve_secret_from_ref(credentials, &writer.signing_ref)
        .map_err(|_| reject("Cannot load the enrolled device writing key"))?
        .ok_or_else(|| reject("The enrolled device writing key is unavailable"))?;
    let bytes = Zeroizing::new(
        STANDARD
            .decode(secret.expose_secret())
            .map_err(|_| reject("Invalid enrolled device writing key"))?,
    );
    let key =
        keypair_from_pkcs8(&bytes).map_err(|_| reject("Invalid enrolled device writing key"))?;
    let mut mutation = MutationItem {
        object_id: next.object_id,
        entity_type: next.entity_type,
        expected_revision: next.revision - 1,
        deleted: next.deleted,
        key_epoch: access.epoch(),
        device_counter: next.sequence,
        encrypted_envelope: next.encrypted_envelope,
        device_signature: String::new(),
    };
    let preimage = mutation_preimage(access.vault_id(), &mutation);
    mutation.device_signature = sign_message(&key, &preimage);
    verify_device_signature(&writer.public_key, &preimage, &mutation.device_signature)
        .map_err(|_| reject("The enrolled signing key does not match this device"))?;
    let pending = PendingEdit {
        server: writer.server,
        user: writer.user,
        device: writer.device,
        base,
        body: CommitBatchRequest {
            protocol_version: 1,
            vault_id: access.vault_id(),
            base_cursor: Some(format!("seq:{base}")),
            idempotency_key: Uuid::new_v4().to_string(),
            mutations: vec![mutation],
        },
    };
    persist_outbox(store, local_key, &pending).await?;
    let remote = flush_outbox(store, client, &access, &writer, remote, &pending).await?;
    let verified = projection::read_cache(store, &remote, &access).await?;
    snapshot(&verified, &access, true)
}

#[cfg(test)]
mod tests {
    use super::*;
    use ring::signature::Ed25519KeyPair;
    use shellumi_core::{
        server::{generate_device_ed25519_keypair, ChangeFeedResponse, MutationAck},
        sync::{HttpRequest, HttpResponse, SyncError},
    };
    use std::sync::{Arc, Mutex};

    #[derive(Clone)]
    struct Relay(Arc<Mutex<RelayState>>);
    struct RelayState {
        remote: VaultResponse,
        rows: Vec<SyncChangeItem>,
        device: Uuid,
        public: String,
        posts: usize,
        lose_reply: bool,
    }

    impl HttpTransport for Relay {
        fn send(&self, req: HttpRequest) -> Result<HttpResponse, SyncError> {
            let mut relay = self.0.lock().unwrap();
            assert!(
                req.headers
                    .iter()
                    .any(|(key, val)| key == "X-Shellumi-Record-Format"
                        && val == "stable_group_graph_v1")
                    || !req.url.contains("/changes") && req.method == "GET"
            );
            let body = if req.method == "POST" {
                assert!(req.url.ends_with("/commits"));
                let body: CommitBatchRequest = serde_json::from_slice(&req.body).unwrap();
                let revision = relay.remote.server_sequence;
                assert_eq!(body.base_cursor, Some(format!("seq:{revision}")));
                assert_eq!(body.vault_id, relay.remote.vault_id);
                let [mutation] = body.mutations.as_slice() else {
                    panic!("one edit expected")
                };
                verify_device_signature(
                    &relay.public,
                    &mutation_preimage(body.vault_id, mutation),
                    &mutation.device_signature,
                )
                .unwrap();
                assert!(!String::from_utf8_lossy(&req.body).contains("fixture-secret-123"));
                let row = SyncChangeItem {
                    sequence: revision + 1,
                    revision: mutation.expected_revision + 1,
                    object_id: mutation.object_id.clone(),
                    entity_type: mutation.entity_type.clone(),
                    deleted: mutation.deleted,
                    author_device_id: relay.device,
                    encrypted_envelope: mutation.encrypted_envelope.clone(),
                    updated_at: 0,
                };
                relay.posts += 1;
                relay.remote.server_sequence = row.sequence;
                let ack = CommitBatchResponse {
                    vault_id: relay.remote.vault_id,
                    commit_sequence: row.sequence,
                    next_cursor: format!("seq:{}", row.sequence),
                    applied: vec![MutationAck {
                        object_id: row.object_id.clone(),
                        assigned_revision: row.revision,
                        server_sequence: row.sequence,
                        deleted: row.deleted,
                    }],
                };
                relay.rows.push(row);
                if std::mem::take(&mut relay.lose_reply) {
                    return Err(SyncError::Network("fixture lost committed response".into()));
                }
                serde_json::to_vec(&ack).unwrap()
            } else if req.url.contains("/changes?") {
                let field = |key: &str| {
                    req.url
                        .split_once('?')
                        .unwrap()
                        .1
                        .split('&')
                        .find_map(|pair| pair.split_once('=').filter(|(name, _)| *name == key))
                        .unwrap()
                        .1
                        .parse::<u64>()
                        .unwrap()
                };
                let since = field("since");
                let rows: Vec<_> = relay
                    .rows
                    .iter()
                    .filter(|row| row.sequence > since)
                    .take(field("limit") as usize)
                    .cloned()
                    .collect();
                let end = since + rows.len() as u64;
                serde_json::to_vec(&ChangeFeedResponse {
                    vault_id: relay.remote.vault_id,
                    latest_sequence: relay.remote.server_sequence,
                    next_cursor: format!("seq:{end}"),
                    has_more: end < relay.remote.server_sequence,
                    records: rows,
                })
                .unwrap()
            } else {
                serde_json::to_vec(&relay.remote).unwrap()
            };
            Ok(HttpResponse::new(200, body))
        }
    }

    fn prepare(
        store: &HostStore,
        cache: &mut Cache,
        access: &FencedVaultAccess,
        writer: &WriterAuthority,
        signing: &Ed25519KeyPair,
        edit: SharedInventoryEdit,
    ) -> PendingEdit {
        let base = cache.sequence;
        let row = candidate(store, cache, access, writer.device, edit).unwrap();
        let mut mutation = MutationItem {
            object_id: row.object_id,
            entity_type: row.entity_type,
            deleted: row.deleted,
            expected_revision: row.revision - 1,
            key_epoch: access.epoch(),
            device_counter: row.sequence,
            encrypted_envelope: row.encrypted_envelope,
            device_signature: String::new(),
        };
        mutation.device_signature =
            sign_message(signing, &mutation_preimage(access.vault_id(), &mutation));
        PendingEdit {
            server: writer.server,
            user: writer.user,
            device: writer.device,
            base,
            body: CommitBatchRequest {
                protocol_version: 1,
                vault_id: access.vault_id(),
                idempotency_key: Uuid::new_v4().to_string(),
                base_cursor: Some(format!("seq:{base}")),
                mutations: vec![mutation],
            },
        }
    }

    #[tokio::test]
    async fn shared_editor_publishes_nested_rdp_and_recovers_exact_durable_edits() {
        let temp = tempfile::tempdir().unwrap();
        let db = temp.path().join("shared-fixture.db");
        let db = db.to_str().unwrap();
        let cache_key = VaultKey::generate().unwrap();
        let mut store = HostStore::open_with_key(db, Some(&cache_key))
            .await
            .unwrap();
        let vault = Uuid::new_v4();
        let access = FencedVaultAccess::test_authority(&store, vault, 1, TeamRole::Owner);
        let (signing, public_key) = generate_device_ed25519_keypair().unwrap();
        let writer = WriterAuthority {
            server: Uuid::new_v4(),
            user: Uuid::new_v4(),
            device: Uuid::new_v4(),
            public_key: public_key.clone(),
            signing_ref: String::new(),
        };
        let mut remote = VaultResponse {
            vault_id: vault,
            tenant_id: Uuid::new_v4(),
            owner_id: writer.user,
            vault_type: "team".into(),
            record_format: VaultRecordFormat::StableGroupGraphV1,
            encrypted_name: None,
            active_key_epoch: 1,
            server_sequence: 0,
            role: "owner".into(),
            created_at: 0,
            updated_at: 0,
        };
        let relay = Relay(Arc::new(Mutex::new(RelayState {
            remote: remote.clone(),
            rows: Vec::new(),
            device: writer.device,
            public: public_key,
            posts: 0,
            lose_reply: true,
        })));
        let mut client =
            ShellumiServerClient::with_transport("https://fixture.invalid", relay.clone());
        client.set_token("fixture");
        client.set_device_id(writer.device);
        let identity = Uuid::new_v4();
        let group = Uuid::new_v4();
        let child = Uuid::new_v4();
        let host = Uuid::new_v4();
        pull(&mut store, &client, &remote, &access).await.unwrap();
        for edit in [
            SharedInventoryEdit::PasswordIdentity {
                id: identity,
                revision: 0,
                name: "Windows".into(),
                username: "operator".into(),
                password: Some(SecretString::new("fixture-secret-123".into())),
            },
            SharedInventoryEdit::Group {
                id: group,
                revision: 0,
                name: "Parent".into(),
                parent: None,
                windows_identity: Some(identity),
            },
            SharedInventoryEdit::Group {
                id: child,
                revision: 0,
                name: "Child".into(),
                parent: Some(group),
                windows_identity: None,
            },
            SharedInventoryEdit::RdpHost {
                id: host,
                revision: 0,
                name: "Workstation".into(),
                hostname: "seat.example.invalid".into(),
                username: String::new(),
                port: 3389,
                windows_domain: None,
                group: Some(child),
                identity: None,
                password: None,
            },
        ] {
            let mut cache = projection::read_cache(&store, &remote, &access)
                .await
                .unwrap();
            let pending = prepare(&store, &mut cache, &access, &writer, &signing, edit);
            persist_outbox(&store, &cache_key, &pending).await.unwrap();
            if pending.base == 0 {
                assert!(flush_outbox(
                    &mut store,
                    &client,
                    &access,
                    &writer,
                    remote.clone(),
                    &pending
                )
                .await
                .is_err());
                drop(store);
                store = HostStore::open_with_key(db, Some(&cache_key))
                    .await
                    .unwrap();
                let resumed = existing_outbox(&store, &cache_key).await.unwrap().unwrap();
                assert_eq!(resumed.body, pending.body);
                remote = remote_metadata(&client, &access).unwrap();
                remote = flush_outbox(&mut store, &client, &access, &writer, remote, &resumed)
                    .await
                    .unwrap();
            } else {
                remote = flush_outbox(&mut store, &client, &access, &writer, remote, &pending)
                    .await
                    .unwrap();
            }
            assert!(existing_outbox(&store, &cache_key).await.unwrap().is_none());
        }
        assert_eq!(relay.0.lock().unwrap().posts, 4);
        let mut cache = projection::read_cache(&store, &remote, &access)
            .await
            .unwrap();
        let view = snapshot(&cache, &access, true).unwrap();
        assert_eq!(view.groups.len(), 2);
        assert_eq!(view.identities.len(), 1);
        let selection = projection::select(&store, &cache, &access, host)
            .unwrap()
            .unwrap();
        assert_eq!(selection.target().destination.username(), "operator");
        assert_eq!(selection.group_path(), ["Parent", "Child"]);
        assert!(candidate(
            &store,
            &mut cache,
            &access,
            writer.device,
            SharedInventoryEdit::Delete {
                kind: EditorRecordKind::PasswordIdentity,
                id: identity,
                revision: 0,
            }
        )
        .is_err());
        assert!(candidate(
            &store,
            &mut cache,
            &access,
            writer.device,
            SharedInventoryEdit::Delete {
                kind: EditorRecordKind::PasswordIdentity,
                id: identity,
                revision: 1,
            }
        )
        .is_err());
    }
}
