//! Verified staging of an explicit fenced Server inventory. This deliberately
//! does not replace the hosts/identity editor or drive live connections.
use super::{
    current_timestamp, enrollment_denied, enrollment_network_error,
    shared_credentials::{resolve_fenced_vault_access, FencedVaultAccess},
    VaultSyncStateRecord, VerifiedRemoteVaultBinding,
};
use crate::{HostStore, SavedHost, StorageError};
use serde::{de::DeserializeOwned, Deserialize, Serialize};
use shellumi_core::{
    group_sync::{PortableGroup, PortableGroupGraph, GROUP_GRAPH_VERSION},
    server::{
        group_record, ShellumiServerClient, SyncChangeItem, VaultRecordFormat, VaultResponse,
    },
    sync::HttpTransport,
    CredentialStore, EncryptedEnvelope, SecretString, SshDestination, VaultCipher, VaultId,
    VaultKey,
};
use std::collections::BTreeMap;
use uuid::Uuid;
pub mod authoring;
mod projection;
pub use projection::{
    prepare_shared_remote_desktop, project_shared_remote_desktops, SharedDesktopGrant,
    SharedDesktopSelection, SharedDesktopTarget,
};

const HOST: &str = "host_inventory_v1";
const IDENTITY: &str = "password_identity_v1";
const STATUS: &str = "fenced_inventory_v1";
const MAX_DELTA: u64 = 4096;
const MAX_RECORDS: usize = 4096;
const MAX_RECORD_CIPHERTEXT: usize = 32768;
const MAX_CACHE_BYTES: usize = 12 * 1024 * 1024;

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SharedHost {
    pub id: Uuid,
    pub name: String,
    pub hostname: String,
    pub username: String,
    pub port: u16,
    pub protocol: String,
    pub windows_domain: Option<String>,
    pub group: Option<Uuid>,
    pub identity: Option<Uuid>,
    pub password: Option<EncryptedEnvelope>,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PasswordIdentity {
    pub id: Uuid,
    pub name: String,
    pub username: String,
    pub password: EncryptedEnvelope,
}

#[derive(Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Cache {
    sequence: u64,
    winners: BTreeMap<String, SyncChangeItem>,
}

enum Live {
    Group(PortableGroup),
    Host(SharedHost),
    Identity(PasswordIdentity),
}

impl SharedHost {
    fn as_saved_host(&self) -> Result<SavedHost, StorageError> {
        if !valid_label(&self.name)
            || !matches!(self.protocol.as_str(), "ssh" | "rdp" | "vnc")
            || self
                .windows_domain
                .as_ref()
                .is_some_and(|domain| self.protocol != "rdp" || !valid_label(domain))
            || self.password.is_some() && self.identity.is_some()
            || self.identity.is_some() && self.protocol == "vnc"
        {
            return Err(reject("Invalid fenced host authentication or metadata"));
        }
        Ok(SavedHost {
            id: 0,
            name: self.name.clone(),
            destination: SshDestination::new(&self.hostname, &self.username, self.port)
                .map_err(|_| reject("Invalid fenced host endpoint"))?,
            group_name: None,
            tags: Vec::new(),
            jump_host: None,
            startup_snippet_id: None,
            protocol: self.protocol.clone(),
            protocol_config: self
                .windows_domain
                .as_ref()
                .map(|domain| serde_json::json!({"domain": domain}).to_string()),
            identity_id: self.identity.map(|_| 1),
            auth_dependency_unresolved: false,
            unresolved_identity_name: None,
        })
    }
}

fn reject(message: &'static str) -> StorageError {
    tracing::warn!(reason = message, "Rejected fenced Server inventory");
    enrollment_denied(message)
}

fn valid_label(text: &str) -> bool {
    !text.trim().is_empty() && text.len() <= 256 && !text.chars().any(char::is_control)
}

fn id_of(change: &SyncChangeItem) -> Result<Uuid, StorageError> {
    Uuid::parse_str(&change.object_id)
        .ok()
        .filter(|id| !id.is_nil() && id.to_string() == change.object_id)
        .ok_or_else(|| reject("Invalid fenced object ID"))
}

fn crypt(
    access: &FencedVaultAccess,
    scope: &VaultId,
    tag: &str,
    data: &[u8],
) -> Result<EncryptedEnvelope, StorageError> {
    let key = VaultKey::from_bytes(*access.key());
    Ok(VaultCipher::new(&key, scope)
        .with_key_epoch(access.epoch())
        .encrypt_record(tag, data)?)
}

fn validate_envelope(
    access: &FencedVaultAccess,
    envelope: &EncryptedEnvelope,
    max: usize,
) -> Result<(), StorageError> {
    if envelope.key_epoch != access.epoch()
        || envelope.format_version != 1
        || envelope.suite != "aes256gcm_dek_v1"
        || !envelope.salt.is_empty()
        || envelope.kdf_iterations != 0
        || envelope.argon2_m_cost.is_some()
        || envelope.argon2_t_cost.is_some()
        || envelope.argon2_p_cost.is_some()
        || envelope.ciphertext.len() > max
    {
        return Err(reject("Invalid fenced record envelope or epoch"));
    }
    Ok(())
}

fn decrypt<T: DeserializeOwned>(
    access: &FencedVaultAccess,
    scope: &VaultId,
    tag: &str,
    envelope: &EncryptedEnvelope,
    max: usize,
) -> Result<T, StorageError> {
    validate_envelope(access, envelope, max)?;
    let key = VaultKey::from_bytes(*access.key());
    let content = VaultCipher::new(&key, scope)
        .with_key_epoch(access.epoch())
        .decrypt_record(tag, envelope)?;
    serde_json::from_slice(&content).map_err(|_| reject("Invalid fenced record payload"))
}

fn remote_scope(access: &FencedVaultAccess) -> Result<VaultId, StorageError> {
    VaultId::new(access.vault_id().to_string()).map_err(|_| reject("Invalid remote vault ID"))
}

fn record_tag(kind: &str, id: Uuid, revision: u64) -> String {
    format!("shellumi:fenced-inventory:v1:{kind}:{id}:{revision}")
}

fn encode<T: Serialize>(payload: &T) -> Result<Vec<u8>, StorageError> {
    serde_json::to_vec(payload).map_err(|_| reject("Unable to encode fenced inventory"))
}

fn seal_record<T: Serialize>(
    access: &FencedVaultAccess,
    kind: &str,
    id: Uuid,
    revision: u64,
    payload: &T,
) -> Result<EncryptedEnvelope, StorageError> {
    if !access.role().can_edit_records() || id.is_nil() || revision == 0 {
        return Err(reject("Shared inventory write is not authorized"));
    }
    let envelope = crypt(
        access,
        &remote_scope(access)?,
        &record_tag(kind, id, revision),
        &encode(payload)?,
    )?;
    if envelope.ciphertext.len() > MAX_RECORD_CIPHERTEXT {
        return Err(reject("Fenced record exceeds the size limit"));
    }
    Ok(envelope)
}

/// Format name for signed host mutations. The transport never sees passwords.
pub const HOST_ENTITY_TYPE: &str = HOST;
/// Format name for signed Password-identity mutations.
pub const PASSWORD_IDENTITY_ENTITY_TYPE: &str = IDENTITY;

pub fn seal_host(
    access: &FencedVaultAccess,
    host: &SharedHost,
    revision: u64,
) -> Result<EncryptedEnvelope, StorageError> {
    let saved = host.as_saved_host()?;
    if let Some(secret) = &host.password {
        access.open_shared_host_password(host.id, &saved, secret)?;
    }
    seal_record(access, HOST, host.id, revision, host)
}

fn identity_password_tag(id: Uuid, username: &str) -> String {
    // Inner AAD is itself encrypted by the authored identity record. The
    // username and password never appear in the relay's outer AAD.
    format!("fenced-inventory-identity-password:v1:{id}:{username}")
}

fn valid_identity_login(id: Uuid, name: &str, username: &str) -> bool {
    !id.is_nil()
        && valid_label(name)
        && valid_label(username)
        && username != "-"
        && !username.chars().any(char::is_whitespace)
}

pub fn seal_password_identity(
    access: &FencedVaultAccess,
    id: Uuid,
    name: &str,
    username: &str,
    password: &SecretString,
    revision: u64,
) -> Result<EncryptedEnvelope, StorageError> {
    if !access.role().can_edit_records()
        || !valid_identity_login(id, name, username)
        || password.expose_secret().is_empty()
        || password.expose_secret().len() > 4096
        || password.expose_secret().contains(['\0', '\r', '\n'])
    {
        return Err(reject(
            "Shared Password identity is invalid or not authorized",
        ));
    }
    let password = crypt(
        access,
        &remote_scope(access)?,
        &identity_password_tag(id, username),
        password.expose_secret().as_bytes(),
    )?;
    seal_record(
        access,
        IDENTITY,
        id,
        revision,
        &PasswordIdentity {
            id,
            name: name.to_owned(),
            username: username.to_owned(),
            password,
        },
    )
}

fn open_live(
    access: &FencedVaultAccess,
    change: &SyncChangeItem,
) -> Result<Option<Live>, StorageError> {
    decode_live(access, change, true)
}

fn decode_live(
    access: &FencedVaultAccess,
    change: &SyncChangeItem,
    verify_secrets: bool,
) -> Result<Option<Live>, StorageError> {
    let id = id_of(change)?;
    if change.author_device_id.is_nil()
        || change.revision == 0
        || !matches!(
            change.entity_type.as_str(),
            group_record::GROUP_ENTITY_TYPE | HOST | IDENTITY
        )
    {
        return Err(reject("Unknown or unversioned fenced inventory record"));
    }
    let content = match (change.deleted, change.encrypted_envelope.as_ref()) {
        (true, None) => return Ok(None),
        (false, Some(record)) if record.ciphertext.len() <= MAX_RECORD_CIPHERTEXT => record,
        _ => return Err(reject("Invalid fenced ciphertext or tombstone")),
    };
    if change.entity_type == group_record::GROUP_ENTITY_TYPE {
        let (_, group) =
            group_record::open(access.vault_id(), access.epoch(), access.key(), change)?;
        return Ok(group.map(Live::Group));
    }
    let scope = remote_scope(access)?;
    let tag = record_tag(&change.entity_type, id, change.revision);
    if change.entity_type == HOST {
        let host: SharedHost = decrypt(access, &scope, &tag, content, MAX_RECORD_CIPHERTEXT)?;
        if host.id != id {
            return Err(reject("Fenced host object ID mismatch"));
        }
        let saved = host.as_saved_host()?;
        if verify_secrets {
            if let Some(password) = &host.password {
                access.open_shared_host_password(id, &saved, password)?;
            }
        }
        Ok(Some(Live::Host(host)))
    } else {
        let identity: PasswordIdentity =
            decrypt(access, &scope, &tag, content, MAX_RECORD_CIPHERTEXT)?;
        if identity.id != id || !valid_identity_login(id, &identity.name, &identity.username) {
            return Err(reject("Invalid fenced Password identity"));
        }
        validate_envelope(access, &identity.password, 5500)?;
        if verify_secrets {
            let key = VaultKey::from_bytes(*access.key());
            let decrypted = VaultCipher::new(&key, &scope)
                .with_key_epoch(access.epoch())
                .decrypt_record(
                    &identity_password_tag(id, &identity.username),
                    &identity.password,
                )?;
            let value = std::str::from_utf8(&decrypted)
                .map_err(|_| reject("Fenced Password identity has invalid encoding"))?;
            if value.is_empty() || value.len() > 4096 || value.contains(['\0', '\r', '\n']) {
                return Err(reject("Invalid fenced identity password contents"));
            }
        }
        Ok(Some(Live::Identity(identity)))
    }
}

fn entry_key(change: &SyncChangeItem) -> String {
    format!("{}:{}", change.entity_type, change.object_id)
}

impl Cache {
    fn apply(
        &mut self,
        access: &FencedVaultAccess,
        change: SyncChangeItem,
    ) -> Result<(), StorageError> {
        if self.sequence.checked_add(1) != Some(change.sequence) {
            return Err(reject("Gap or replay in fenced inventory feed"));
        }
        open_live(access, &change)?;
        let key = entry_key(&change);
        let next_revision = self
            .winners
            .get(&key)
            .map_or(Some(1), |before| before.revision.checked_add(1));
        if next_revision != Some(change.revision)
            || !self.winners.contains_key(&key)
                && (change.deleted || self.winners.len() >= MAX_RECORDS)
        {
            return Err(reject("Unexpected fenced record revision or deletion"));
        }
        self.sequence = change.sequence;
        self.winners.insert(key, change);
        Ok(())
    }

    fn validate_graph(&self, access: &FencedVaultAccess) -> Result<(), StorageError> {
        let mut groups = Vec::new();
        let mut identities = BTreeMap::new();
        let mut hosts = Vec::new();
        for (key, record) in &self.winners {
            if record.sequence == 0 || record.sequence > self.sequence || key != &entry_key(record)
            {
                return Err(reject("Invalid fenced cache record index"));
            }
            match open_live(access, record)? {
                Some(Live::Host(value)) => hosts.push(value),
                Some(Live::Group(value)) => groups.push(value),
                Some(Live::Identity(value)) => {
                    identities.insert(value.id.to_string(), identities.len() as i64 + 1);
                }
                None => (),
            }
        }
        for host in hosts {
            if host
                .group
                .is_some_and(|id| !groups.iter().any(|group| group.id == id))
                || host
                    .identity
                    .is_some_and(|id| !identities.contains_key(&id.to_string()))
            {
                return Err(reject("Fenced host links to a missing group or identity"));
            }
        }
        PortableGroupGraph {
            version: GROUP_GRAPH_VERSION,
            groups,
        }
        .resolve(&identities)
        .map_err(|_| reject("Fenced group graph contains invalid or deleted dependencies"))?;
        Ok(())
    }
}

fn cache_key(access: &FencedVaultAccess, local_vault: &VaultId) -> String {
    format!(
        "fenced_inventory_v1:{}:{}",
        local_vault.as_str(),
        access.vault_id()
    )
}

async fn pull<T: HttpTransport>(
    store: &mut HostStore,
    client: &ShellumiServerClient<T>,
    remote: &VaultResponse,
    access: &FencedVaultAccess,
) -> Result<u64, StorageError> {
    if !access.matches_cache(store)?
        || remote.vault_id != access.vault_id()
        || remote.active_key_epoch != access.epoch()
        || remote.record_format != VaultRecordFormat::StableGroupGraphV1
        || remote.role.parse::<shellumi_core::TeamRole>().ok() != Some(access.role())
    {
        return Err(reject("Fenced inventory authority changed"));
    }
    let local_vault = store.vault_id().clone();
    let key = cache_key(access, &local_vault);
    let stored = store.get_encrypted_vault_directory(&key).await?;
    let progress = store.get_vault_sync_state(local_vault.as_str()).await?;
    let mut cache = match (&stored, &progress) {
        (None, None) => Cache::default(),
        (Some(raw), Some(progress))
            if raw.len() <= MAX_CACHE_BYTES
                && progress.status == STATUS
                && progress.active_key_epoch == access.epoch()
                && progress.last_cursor.as_deref()
                    == Some(format!("seq:{}", progress.server_sequence).as_str()) =>
        {
            let envelope =
                serde_json::from_str(raw).map_err(|_| reject("Invalid fenced cache envelope"))?;
            let cache: Cache = decrypt(access, &local_vault, &key, &envelope, MAX_CACHE_BYTES)?;
            if cache.sequence != progress.server_sequence || cache.winners.len() > MAX_RECORDS {
                return Err(reject("Fenced cache and cursor disagree"));
            }
            cache
        }
        _ => {
            return Err(reject(
                "Fenced inventory cannot reuse another sync mode or epoch",
            ))
        }
    };
    let target = remote.server_sequence;
    if target > i64::MAX as u64
        || !(cache.sequence..=cache.sequence.saturating_add(MAX_DELTA)).contains(&target)
    {
        return Err(reject(
            "Fenced inventory history exceeds the bounded delta window",
        ));
    }
    while cache.sequence < target {
        let limit = (target - cache.sequence).min(500) as usize;
        let cursor = format!("seq:{}", cache.sequence);
        let page = client
            .fetch_changes_for_vault(remote, Some(cache.sequence), Some(&cursor), Some(limit))
            .map_err(enrollment_network_error)?;
        let end = cache.sequence + page.records.len() as u64;
        if page.vault_id != access.vault_id()
            || page.latest_sequence < target
            || page.records.is_empty()
            || page.records.len() > limit
            || page.next_cursor != format!("seq:{end}")
            || page.has_more != (end < page.latest_sequence)
        {
            return Err(reject("Invalid or incomplete fenced inventory page"));
        }
        for record in page.records {
            cache.apply(access, record)?;
        }
    }
    cache.validate_graph(access)?;
    let plaintext = encode(&cache)?;
    if plaintext.len() > MAX_CACHE_BYTES / 2 {
        return Err(reject("Fenced inventory exceeds the staging quota"));
    }
    let sealed = serde_json::to_string(&crypt(access, &local_vault, &key, &plaintext)?)
        .map_err(|_| reject("Unable to seal fenced inventory cache"))?;

    store.connection.execute("BEGIN IMMEDIATE", ()).await?;
    let write = async {
        if store.get_vault_sync_state(local_vault.as_str()).await? != progress
            || store.get_encrypted_vault_directory(&key).await? != stored
            || !store
                .get_pending_mutations(local_vault.as_str())
                .await?
                .is_empty()
            || !store.list().await?.is_empty()
            || !store.list_groups().await?.is_empty()
            || !store.list_identities().await?.is_empty()
        {
            return Err(reject(
                "Fenced inventory cannot overwrite local or concurrently changed state",
            ));
        }
        store.save_encrypted_vault_directory(&key, &sealed).await?;
        store
            .save_vault_sync_state(&VaultSyncStateRecord {
                vault_id: local_vault.as_str().to_owned(),
                status: STATUS.into(),
                server_sequence: target,
                last_cursor: Some(format!("seq:{target}")),
                last_synced_at: Some(current_timestamp()),
                active_key_epoch: access.epoch(),
                ..VaultSyncStateRecord::default()
            })
            .await?;
        store.connection.execute("COMMIT", ()).await?;
        Ok::<_, StorageError>(target)
    }
    .await;
    if write.is_err() && store.connection.execute("ROLLBACK", ()).await.is_err() {
        tracing::error!("Fenced inventory cache rollback failed");
    }
    write
}

/// Stage the authenticated provider feed without enabling live dispatch.
pub async fn pull_verified_inventory<T: HttpTransport>(
    registry: &HostStore,
    store: &mut HostStore,
    binding: &VerifiedRemoteVaultBinding,
    client: &ShellumiServerClient<T>,
    credentials: &dyn CredentialStore,
) -> Result<u64, StorageError> {
    let access = resolve_fenced_vault_access(registry, store, binding, client, credentials).await?;
    let remote = client
        .get_vault(access.vault_id())
        .map_err(enrollment_network_error)?;
    pull(store, client, &remote, &access).await
}

#[cfg(test)]
mod tests {
    use super::*;
    use shellumi_core::{
        server::ChangeFeedResponse,
        sync::{HttpRequest, HttpResponse, SyncError},
        TeamRole,
    };
    use std::{collections::VecDeque, sync::Mutex};

    struct Fixture(Mutex<VecDeque<(u64, ChangeFeedResponse)>>);
    impl HttpTransport for Fixture {
        fn send(&self, request: HttpRequest) -> Result<HttpResponse, SyncError> {
            let (since, feed) = self.0.lock().unwrap().pop_front().unwrap();
            assert_eq!(request.method, "GET");
            assert!(request
                .url
                .contains(&format!("since={since}&cursor=seq:{since}")));
            assert!(request.headers.iter().any(|(key, value)| {
                key.eq_ignore_ascii_case("X-Shellumi-Record-Format")
                    && value == "stable_group_graph_v1"
            }));
            Ok(HttpResponse::new(200, serde_json::to_vec(&feed).unwrap()))
        }
    }

    fn client(
        pages: impl IntoIterator<Item = (u64, ChangeFeedResponse)>,
    ) -> ShellumiServerClient<Fixture> {
        let mut client = ShellumiServerClient::with_transport(
            "https://fixture.invalid",
            Fixture(Mutex::new(pages.into_iter().collect())),
        );
        client.set_token("fixture-token");
        client.set_device_id(Uuid::new_v4());
        client
    }

    #[tokio::test]
    async fn mixed_fenced_records_stage_atomically_and_delete_credentials_with_their_host() {
        let mut receiver = HostStore::open(":memory:").await.unwrap();
        let remote_id = Uuid::new_v4();
        let writer = FencedVaultAccess::test_authority(&receiver, remote_id, 2, TeamRole::Editor);
        let reader = FencedVaultAccess::test_authority(&receiver, remote_id, 2, TeamRole::Viewer);
        let foreign =
            FencedVaultAccess::test_authority(&receiver, Uuid::new_v4(), 2, TeamRole::Viewer);
        let later_epoch =
            FencedVaultAccess::test_authority(&receiver, remote_id, 3, TeamRole::Viewer);
        let identity = Uuid::new_v4();
        let group = PortableGroup {
            id: Uuid::new_v4(),
            parent_id: None,
            name: "Root".into(),
            default_username: None,
            default_port: None,
            tags: Vec::new(),
            ssh_identity_sync_id: None,
            windows_identity_sync_id: Some(identity.to_string()),
        };
        let mut child = group.clone();
        child.id = Uuid::new_v4();
        child.parent_id = Some(group.id);
        child.name = "Child".into();
        child.windows_identity_sync_id = None;
        let host = SharedHost {
            id: Uuid::new_v4(),
            name: "Desk".into(),
            hostname: "seat.example".into(),
            username: "operator".into(),
            port: 3389,
            protocol: "rdp".into(),
            windows_domain: None,
            group: Some(child.id),
            identity: None,
            password: None,
        };
        let secret = SecretString::new("not-a-real-password".to_owned());
        let author = Uuid::new_v4();
        let live = |sequence, id: Uuid, kind: &str, envelope: EncryptedEnvelope| SyncChangeItem {
            sequence,
            object_id: id.to_string(),
            entity_type: kind.into(),
            revision: 1,
            deleted: false,
            author_device_id: author,
            encrypted_envelope: Some(envelope),
            updated_at: 0,
        };
        let tomb = |sequence, previous: &SyncChangeItem| SyncChangeItem {
            sequence,
            revision: 2,
            deleted: true,
            encrypted_envelope: None,
            ..previous.clone()
        };
        let identity_record = live(
            1,
            identity,
            IDENTITY,
            seal_password_identity(&writer, identity, "Windows", "operator", &secret, 1).unwrap(),
        );
        assert!(!serde_json::to_string(&identity_record)
            .unwrap()
            .contains(secret.expose_secret()));
        assert!(open_live(&foreign, &identity_record).is_err());
        assert!(open_live(&later_epoch, &identity_record).is_err());
        let group_record = live(
            2,
            group.id,
            group_record::GROUP_ENTITY_TYPE,
            group_record::seal(remote_id, 2, writer.key(), &group).unwrap(),
        );
        let child_record = live(
            3,
            child.id,
            group_record::GROUP_ENTITY_TYPE,
            group_record::seal(remote_id, 2, writer.key(), &child).unwrap(),
        );
        let host_record = live(4, host.id, HOST, seal_host(&writer, &host, 1).unwrap());
        assert!(seal_host(&reader, &host, 1).is_err());
        assert!(open_live(
            &reader,
            &SyncChangeItem {
                revision: 2,
                ..host_record.clone()
            }
        )
        .is_err());

        let page = |last, head, records| ChangeFeedResponse {
            vault_id: remote_id,
            latest_sequence: head,
            next_cursor: format!("seq:{last}"),
            has_more: last < head,
            records,
        };
        let mut remote = VaultResponse {
            vault_id: remote_id,
            tenant_id: Uuid::new_v4(),
            owner_id: Uuid::new_v4(),
            vault_type: "team".into(),
            record_format: VaultRecordFormat::StableGroupGraphV1,
            encrypted_name: None,
            active_key_epoch: 2,
            server_sequence: 4,
            role: "viewer".into(),
            created_at: 0,
            updated_at: 0,
        };
        let initial = client([
            (0, page(1, 4, vec![identity_record.clone()])),
            (
                1,
                page(
                    4,
                    4,
                    vec![
                        group_record.clone(),
                        child_record.clone(),
                        host_record.clone(),
                    ],
                ),
            ),
        ]);
        assert_eq!(
            pull(&mut receiver, &initial, &remote, &reader)
                .await
                .unwrap(),
            4
        );
        let vault = receiver.vault_id().clone();
        let cache_id = cache_key(&reader, &vault);
        let initial_payload = receiver
            .get_encrypted_vault_directory(&cache_id)
            .await
            .unwrap()
            .unwrap();
        assert!(!initial_payload.contains("seat.example"));
        assert!(receiver.list().await.unwrap().is_empty());

        let cache = projection::read_cache(&receiver, &remote, &reader)
            .await
            .unwrap();
        let options = projection::list(&receiver, &cache, &reader).unwrap();
        assert_eq!(options.len(), 1);
        let selected = &options[0];
        assert_eq!(selected.host_id(), host.id);
        assert_eq!(selected.group_path(), &["Root", "Child"]);
        let target = selected.target();
        let grant = projection::resolve(&receiver, &cache, &reader, selected, target).unwrap();
        assert_eq!(
            grant.into_password_for(target).unwrap().expose_secret(),
            secret.expose_secret()
        );
        let changed = SharedDesktopTarget {
            destination: SshDestination::new("different.example", "operator", 3389).unwrap(),
            ..target.clone()
        };
        assert!(projection::resolve(&receiver, &cache, &reader, selected, &changed).is_err());
        assert!(projection::resolve(&receiver, &cache, &foreign, selected, target).is_err());
        let stale = projection::resolve(&receiver, &cache, &reader, selected, target).unwrap();
        assert!(stale.into_password_for(&changed).is_err());
        remote.server_sequence = 5;
        assert!(projection::read_cache(&receiver, &remote, &reader)
            .await
            .is_err());
        let deleting_identity = tomb(5, &identity_record);
        let dangling = client([(4, page(5, 5, vec![deleting_identity.clone()]))]);
        assert!(pull(&mut receiver, &dangling, &remote, &reader)
            .await
            .is_err());
        assert_eq!(
            receiver
                .get_encrypted_vault_directory(&cache_id)
                .await
                .unwrap()
                .as_deref(),
            Some(initial_payload.as_str())
        );
        assert_eq!(
            receiver
                .get_vault_sync_state(vault.as_str())
                .await
                .unwrap()
                .unwrap()
                .server_sequence,
            4
        );

        remote.server_sequence = 8;
        let all = client([(
            4,
            page(
                8,
                8,
                vec![
                    deleting_identity,
                    tomb(6, &child_record),
                    tomb(7, &group_record),
                    tomb(8, &host_record),
                ],
            ),
        )]);
        assert_eq!(
            pull(&mut receiver, &all, &remote, &reader).await.unwrap(),
            8
        );
        let raw = receiver
            .get_encrypted_vault_directory(&cache_id)
            .await
            .unwrap()
            .unwrap();
        let stored: Cache = decrypt(
            &reader,
            &vault,
            &cache_id,
            &serde_json::from_str(&raw).unwrap(),
            MAX_CACHE_BYTES,
        )
        .unwrap();
        assert!(stored
            .winners
            .values()
            .all(|row| row.deleted && row.encrypted_envelope.is_none()));
        assert_eq!(stored.sequence, 8);
        assert!(projection::list(&receiver, &stored, &reader)
            .unwrap()
            .is_empty());
        assert!(projection::resolve(&receiver, &stored, &reader, selected, target).is_err());
        let mut new_remote = remote;
        new_remote.active_key_epoch = 3;
        assert!(pull(&mut receiver, &client([]), &new_remote, &later_epoch)
            .await
            .is_err());
        assert_eq!(
            receiver
                .get_vault_sync_state(vault.as_str())
                .await
                .unwrap()
                .unwrap()
                .server_sequence,
            8
        );
    }
}
