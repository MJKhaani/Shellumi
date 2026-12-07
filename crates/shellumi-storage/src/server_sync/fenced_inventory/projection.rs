//! Read-only projection and one-use connection authorization. The current
//! Desktop transport does not dispatch this type yet.
use super::*;
use shellumi_core::ConnectionProtocol;
use std::time::{Duration, Instant};

const GRANT_LIFETIME: Duration = Duration::from_secs(5);

/// Exact endpoint approved by the shared-vault resolver. Nobody can receive a
/// shared password by changing the device, protocol or account before dialing.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct SharedDesktopTarget {
    pub protocol: ConnectionProtocol,
    pub destination: SshDestination,
    pub windows_domain: Option<String>,
}

/// Non-secret inventory row. The private stamp cannot be supplied by a local
/// editor and is discarded whenever the active vault or verified head changes.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct SharedDesktopSelection {
    local_vault: VaultId,
    remote_vault: Uuid,
    epoch: u32,
    head: u64,
    host: Uuid,
    host_revision: u64,
    identity: Option<(Uuid, u64)>,
    target: SharedDesktopTarget,
    name: String,
    group_path: Vec<String>,
}

impl SharedDesktopSelection {
    pub fn host_id(&self) -> Uuid {
        self.host
    }
    pub fn target(&self) -> &SharedDesktopTarget {
        &self.target
    }
    pub fn name(&self) -> &str {
        &self.name
    }
    pub fn group_path(&self) -> &[String] {
        &self.group_path
    }
}

/// Worker-owned, not cloneable or printable. Consume immediately at dispatch.
pub struct SharedDesktopGrant {
    issued: Instant,
    target: SharedDesktopTarget,
    password: SecretString,
}

impl SharedDesktopGrant {
    pub fn into_password_for(
        self,
        actual: &SharedDesktopTarget,
    ) -> Result<SecretString, StorageError> {
        if &self.target != actual || self.issued.elapsed() >= GRANT_LIFETIME {
            return Err(reject(
                "Shared remote desktop endpoint changed or authorization expired",
            ));
        }
        Ok(self.password)
    }
}

fn verify_head(
    store: &HostStore,
    remote: &VaultResponse,
    access: &FencedVaultAccess,
    head: u64,
) -> Result<(), StorageError> {
    if !access.matches_cache(store)?
        || remote.vault_id != access.vault_id()
        || remote.record_format != VaultRecordFormat::StableGroupGraphV1
        || remote.active_key_epoch != access.epoch()
        || remote.server_sequence != head
        || remote.role.parse::<shellumi_core::TeamRole>().ok() != Some(access.role())
    {
        return Err(reject(
            "Shared remote desktop inventory is stale or unauthorized",
        ));
    }
    Ok(())
}

pub(super) async fn read_cache(
    store: &HostStore,
    remote: &VaultResponse,
    access: &FencedVaultAccess,
) -> Result<Cache, StorageError> {
    verify_head(store, remote, access, remote.server_sequence)?;
    store.connection.execute("BEGIN", ()).await?;
    let loaded = async {
        let key = cache_key(access, store.vault_id());
        let progress = store
            .get_vault_sync_state(store.vault_id().as_str())
            .await?
            .ok_or_else(|| reject("Shared inventory has not been synchronized"))?;
        if progress.status != STATUS
            || progress.active_key_epoch != access.epoch()
            || progress.server_sequence != remote.server_sequence
            || progress.last_cursor.as_deref()
                != Some(format!("seq:{}", remote.server_sequence).as_str())
            || !store
                .get_pending_mutations(store.vault_id().as_str())
                .await?
                .is_empty()
        {
            return Err(reject(
                "Synchronize the selected shared inventory before connecting",
            ));
        }
        let serialized = store
            .get_encrypted_vault_directory(&key)
            .await?
            .filter(|data| data.len() <= MAX_CACHE_BYTES)
            .ok_or_else(|| reject("Shared inventory cache is missing or too large"))?;
        let envelope = serde_json::from_str(&serialized)
            .map_err(|_| reject("Invalid shared inventory cache envelope"))?;
        let cache: Cache = decrypt(access, store.vault_id(), &key, &envelope, MAX_CACHE_BYTES)?;
        if cache.sequence != remote.server_sequence || cache.winners.len() > MAX_RECORDS {
            return Err(reject(
                "Shared inventory cursor disagrees with its authenticated cache",
            ));
        }
        store.connection.execute("COMMIT", ()).await?;
        Ok(cache)
    }
    .await;
    if loaded.is_err() && store.connection.execute("ROLLBACK", ()).await.is_err() {
        tracing::error!("Shared desktop cache read rollback failed");
    }
    loaded
}

fn active_row<'a>(
    cache: &'a Cache,
    kind: &str,
    id: Uuid,
) -> Result<&'a SyncChangeItem, StorageError> {
    cache
        .winners
        .get(&format!("{kind}:{id}"))
        .filter(|row| {
            !row.deleted
                && row.object_id == id.to_string()
                && row.entity_type == kind
                && row.sequence <= cache.sequence
        })
        .ok_or_else(|| reject("The selected shared object is missing or deleted"))
}

pub(super) fn group_path(
    cache: &Cache,
    access: &FencedVaultAccess,
    mut id: Option<Uuid>,
) -> Result<(Vec<String>, Option<Uuid>), StorageError> {
    let mut names = Vec::new();
    let mut identity = None;
    let mut visited = std::collections::BTreeSet::new();
    while let Some(group_id) = id {
        if !visited.insert(group_id) || visited.len() > MAX_RECORDS {
            return Err(reject("Invalid shared group ancestry"));
        }
        let Some(Live::Group(group)) = open_live(
            access,
            active_row(cache, group_record::GROUP_ENTITY_TYPE, group_id)?,
        )?
        else {
            return Err(reject("A shared group was deleted"));
        };
        if identity.is_none() {
            identity = group
                .windows_identity_sync_id
                .as_deref()
                .map(|value| {
                    Uuid::parse_str(value).map_err(|_| reject("Invalid shared group identity"))
                })
                .transpose()?;
        }
        names.push(group.name);
        id = group.parent_id;
    }
    names.reverse();
    Ok((names, identity))
}

pub(super) fn select(
    store: &HostStore,
    cache: &Cache,
    access: &FencedVaultAccess,
    id: Uuid,
) -> Result<Option<SharedDesktopSelection>, StorageError> {
    let row = active_row(cache, HOST, id)?;
    let Some(Live::Host(host)) = decode_live(access, row, false)? else {
        return Err(reject("The selected shared host is no longer available"));
    };
    let protocol = match host.protocol.as_str() {
        "rdp" => ConnectionProtocol::Rdp,
        "vnc" => ConnectionProtocol::Vnc,
        _ => return Ok(None),
    };
    let (group_path, inherited) = group_path(cache, access, host.group)?;
    let mut identity_stamp = None;
    let mut username = host.username.clone();
    if host.password.is_none() {
        if protocol != ConnectionProtocol::Rdp {
            return Ok(None);
        }
        let Some(identity_id) = host.identity.or(inherited) else {
            return Ok(None);
        };
        let identity_row = active_row(cache, IDENTITY, identity_id)?;
        let Some(Live::Identity(identity)) = decode_live(access, identity_row, false)? else {
            return Err(reject("Shared Password identity was deleted"));
        };
        if !matches!(username.as_str(), "" | "-") && username != identity.username {
            return Ok(None);
        }
        username = identity.username;
        identity_stamp = Some((identity_id, identity_row.revision));
    }
    let destination = SshDestination::new(&host.hostname, &username, host.port)
        .map_err(|_| reject("Invalid shared remote desktop endpoint"))?;
    Ok(Some(SharedDesktopSelection {
        local_vault: store.vault_id().clone(),
        remote_vault: access.vault_id(),
        epoch: access.epoch(),
        head: cache.sequence,
        host: id,
        host_revision: row.revision,
        identity: identity_stamp,
        target: SharedDesktopTarget {
            protocol,
            destination,
            windows_domain: host.windows_domain,
        },
        name: host.name,
        group_path,
    }))
}

pub(super) fn list(
    store: &HostStore,
    cache: &Cache,
    access: &FencedVaultAccess,
) -> Result<Vec<SharedDesktopSelection>, StorageError> {
    let mut rows = Vec::new();
    for row in cache
        .winners
        .values()
        .filter(|row| row.entity_type == HOST && !row.deleted)
    {
        if let Some(candidate) = select(store, cache, access, id_of(row)?)? {
            rows.push(candidate);
        }
    }
    rows.sort_by(|a, b| (&a.group_path, &a.name, a.host).cmp(&(&b.group_path, &b.name, b.host)));
    Ok(rows)
}

pub(super) fn resolve(
    store: &HostStore,
    cache: &Cache,
    access: &FencedVaultAccess,
    chosen: &SharedDesktopSelection,
    actual: &SharedDesktopTarget,
) -> Result<SharedDesktopGrant, StorageError> {
    if chosen.local_vault != *store.vault_id()
        || chosen.remote_vault != access.vault_id()
        || chosen.epoch != access.epoch()
        || chosen.head != cache.sequence
        || &chosen.target != actual
        || !access.matches_cache(store)?
        || select(store, cache, access, chosen.host)?.as_ref() != Some(chosen)
    {
        return Err(reject(
            "Shared inventory or the selected target changed; select it again",
        ));
    }
    let Some(Live::Host(host)) = open_live(access, active_row(cache, HOST, chosen.host)?)? else {
        return Err(reject("Selected shared host was deleted"));
    };
    let password = if let Some(envelope) = &host.password {
        access.open_shared_host_password(chosen.host, &host.as_saved_host()?, envelope)?
    } else {
        let (identity_id, _) = chosen
            .identity
            .ok_or_else(|| reject("Shared host has no verified password"))?;
        let Some(Live::Identity(identity)) =
            open_live(access, active_row(cache, IDENTITY, identity_id)?)?
        else {
            return Err(reject("Selected shared Password identity was deleted"));
        };
        if identity.username != actual.destination.username() {
            return Err(reject(
                "Shared identity account does not match the requested target",
            ));
        }
        let key = VaultKey::from_bytes(*access.key());
        let scope = remote_scope(access)?;
        let decrypted = VaultCipher::new(&key, &scope)
            .with_key_epoch(access.epoch())
            .decrypt_record(
                &identity_password_tag(identity_id, &identity.username),
                &identity.password,
            )?;
        SecretString::new(
            std::str::from_utf8(&decrypted)
                .map_err(|_| reject("Invalid shared password encoding"))?
                .to_owned(),
        )
    };
    Ok(SharedDesktopGrant {
        issued: Instant::now(),
        target: actual.clone(),
        password,
    })
}

/// Recheck provider membership/device/epoch and present only exact-head,
/// read-only connectable metadata. Nothing here projects local editor rows.
pub async fn project_shared_remote_desktops<T: HttpTransport>(
    registry: &HostStore,
    store: &HostStore,
    binding: &VerifiedRemoteVaultBinding,
    client: &ShellumiServerClient<T>,
    credentials: &dyn CredentialStore,
) -> Result<Vec<SharedDesktopSelection>, StorageError> {
    let access = resolve_fenced_vault_access(registry, store, binding, client, credentials).await?;
    let remote = client
        .get_vault(access.vault_id())
        .map_err(enrollment_network_error)?;
    let cache = read_cache(store, &remote, &access).await?;
    list(store, &cache, &access)
}

/// Worker entry point: do not invoke this from render or reuse the result on
/// reconnect. A fresh authorized head must agree with the selected row.
pub async fn prepare_shared_remote_desktop<T: HttpTransport>(
    registry: &HostStore,
    store: &HostStore,
    binding: &VerifiedRemoteVaultBinding,
    client: &ShellumiServerClient<T>,
    credentials: &dyn CredentialStore,
    chosen: &SharedDesktopSelection,
    actual: &SharedDesktopTarget,
) -> Result<SharedDesktopGrant, StorageError> {
    let access = resolve_fenced_vault_access(registry, store, binding, client, credentials).await?;
    let remote = client
        .get_vault(access.vault_id())
        .map_err(enrollment_network_error)?;
    let cache = read_cache(store, &remote, &access).await?;
    // Reconfirm after I/O and before issuing a grant. A stale cache or a role,
    // key, ownership or provider head transition cannot silently reuse it.
    let final_access =
        resolve_fenced_vault_access(registry, store, binding, client, credentials).await?;
    let final_remote = client
        .get_vault(access.vault_id())
        .map_err(enrollment_network_error)?;
    verify_head(store, &final_remote, &final_access, cache.sequence)?;
    if access.role() != final_access.role()
        || access.epoch() != final_access.epoch()
        || access.vault_id() != final_access.vault_id()
    {
        return Err(reject("Shared remote desktop authority changed"));
    }
    let final_cache = read_cache(store, &final_remote, &final_access).await?;
    resolve(store, &final_cache, &final_access, chosen, actual)
}
