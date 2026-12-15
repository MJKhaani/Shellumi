//! JNI bridge to the desktop-compatible vault. A single worker owns the
//! database connection; Java receives opaque tokens, never the DEK.
use crate::{
    android_credentials::{backup_code, lineage_name, AndroidCredentials, DriveReadTransport},
    jresult, jtext, start_ssh_session, valid_pin,
};
use jni::{
    objects::{JByteArray, JClass, JObject, JString},
    sys::{jboolean, jlong, jstring, JNI_TRUE},
    JNIEnv,
};
use serde_json::{json, Value};
use shellumi_core::{
    parse_quick_connect_target, resolve_effective_destination_with_identity, AuthMethod, HostGroup,
    NewIdentity, Snippet, VaultCredentialStore,
};
use shellumi_storage::mobile_vault::{
    additional_vault_state, default_vault_state, LocalVaultState, MobileLocalVault,
    MobileVaultError,
};
use shellumi_storage::{
    CredentialCleanupStatus, CredentialOpPhase, CredentialOperationRecord, HostStore, SavedHost,
};
use std::{
    path::PathBuf,
    sync::{
        atomic::{AtomicBool, Ordering},
        mpsc::{self, Sender},
        Arc, Mutex, OnceLock,
    },
    thread,
};
use zeroize::Zeroizing;

type Reply = Sender<Value>;

enum Request {
    Inventory(Reply),
    AddSsh(String, String, Reply),
    Mutate(Value, Reply),
    SavePassword(Option<i64>, String, String, Zeroizing<Vec<u8>>, Reply),
    DeleteIdentity(i64, Reply),
    ConnectSaved(i64, String, bool, Zeroizing<Vec<u8>>, Reply),
    ImportKey(String, String, String, Zeroizing<Vec<u8>>, Reply),
    CreateVault(String, Zeroizing<Vec<u8>>, Reply),
    RecoveryCode(Zeroizing<Vec<u8>>, Reply),
    ExportBackup(Zeroizing<Vec<u8>>, Reply),
    VaultDirectory(Reply),
    SelectVault(String, Reply),
    Stop,
}

struct Worker {
    token: i64,
    tx: Sender<Request>,
    canceled: Arc<AtomicBool>,
    done: Arc<AtomicBool>,
}

#[derive(Default)]
struct Registry {
    last_token: i64,
    epoch: i64,
    authorized_selection: Option<(String, String)>,
    worker: Option<Worker>,
}

static REGISTRY: OnceLock<Mutex<Registry>> = OnceLock::new();

fn registry() -> &'static Mutex<Registry> {
    REGISTRY.get_or_init(|| Mutex::new(Registry::default()))
}

fn failure(code: &str) -> Value {
    json!({"ok": false, "error": code})
}

fn reply(env: &mut JNIEnv, value: Value) -> jstring {
    jresult(env, &value.to_string())
}

fn worker_current(token: i64) -> bool {
    registry().lock().is_ok_and(|r| {
        r.worker.as_ref().is_some_and(|w| {
            w.token == token
                && !w.canceled.load(Ordering::Acquire)
                && !w.done.load(Ordering::Acquire)
        })
    })
}

fn editable_host(h: &SavedHost) -> bool {
    h.protocol == "ssh"
        && h.jump_host.is_none()
        && h.startup_snippet_id.is_none()
        && h.protocol_config.is_none()
        && !h.auth_dependency_unresolved
        && h.unresolved_identity_name.is_none()
}

fn field<'a>(value: &'a Value, key: &str, max: usize) -> Option<&'a str> {
    value.get(key)?.as_str().filter(|s| s.len() <= max)
}

async fn mutate(vault: &mut MobileLocalVault, value: Value) -> Value {
    let store = vault.store_mut();
    match value["op"].as_str() {
        Some("save_host") => {
            let Some(name) = field(&value, "name", 128).filter(|s| !s.trim().is_empty()) else {
                return failure("invalid_host");
            };
            let Some(target) = field(&value, "target", 1024) else {
                return failure("invalid_host");
            };
            let Ok(dest) = parse_quick_connect_target(target) else {
                return failure("invalid_host");
            };
            let group = value["group"].as_str().filter(|s| !s.is_empty());
            let identity = value["identity_id"].as_i64();
            if let Some(id) = identity {
                if !matches!(store.get_identity(id).await, Ok(Some(i)) if i.auth_method == AuthMethod::Password || i.is_imported_ssh_key())
                {
                    return failure("invalid_identity");
                }
            }
            if let Some(group) = group {
                if group.len() > 128 || !matches!(store.get_group(group).await, Ok(Some(_))) {
                    return failure("invalid_group");
                }
            }
            if let Some(id) = value["id"].as_i64() {
                let Ok(Some(old)) = store.get_host(id).await else {
                    return failure("not_found");
                };
                if !editable_host(&old)
                    || (old.identity_id.is_some()
                        && !value
                            .get("identity_id")
                            .is_some_and(|v| v.is_null() || v.is_i64()))
                {
                    return failure("unsupported_edit");
                }
                match store
                    .update_full(
                        id, name, &dest, group, &old.tags, None, None, "ssh", None, identity,
                    )
                    .await
                {
                    Ok(true) => json!({"ok": true}),
                    _ => failure("save_failed"),
                }
            } else {
                match store
                    .add_full(name, &dest, group, &[], None, None, "ssh", None, identity)
                    .await
                {
                    Ok(id) => json!({"ok": true, "id": id}),
                    Err(_) => failure("save_failed"),
                }
            }
        }
        Some("delete_host") => {
            let Some(id) = value["id"].as_i64() else {
                return failure("invalid_host");
            };
            let Ok(Some(host)) = store.get_host(id).await else {
                return failure("not_found");
            };
            if !editable_host(&host) {
                return failure("unsupported_edit");
            }
            if !matches!(store.list_tunnels().await, Ok(t) if !t.iter().any(|t| t.host_id == Some(id)))
            {
                return failure("dependent_records");
            }
            // Workspaces may reference host IDs. Do not delete hosts while any
            // workspace exists until the shared dependency checks are integrated.
            if !matches!(store.list_workspaces().await, Ok(w) if w.is_empty()) {
                return failure("dependent_records");
            }
            match store.delete(id).await {
                Ok(true) => json!({"ok": true}),
                _ => failure("save_failed"),
            }
        }
        Some("save_group") => {
            let Some(name) = field(&value, "name", 128) else {
                return failure("invalid_group");
            };
            let parent = value["parent"]
                .as_str()
                .filter(|s| !s.is_empty())
                .map(str::to_owned);
            if parent.as_ref().is_some_and(|p| p.len() > 128) {
                return failure("invalid_group");
            }
            let original = value["original"].as_str();
            let mut group = if let Some(original) = original {
                if !matches!(
                    store.is_group_auth_dependency_unresolved(original).await,
                    Ok(false)
                ) {
                    return failure("unsupported_edit");
                }
                match store.get_group(original).await {
                    Ok(Some(g)) => g,
                    _ => return failure("not_found"),
                }
            } else {
                match HostGroup::new(name, None, None, &[]) {
                    Ok(g) => g,
                    Err(_) => return failure("invalid_group"),
                }
            };
            group.name = name.trim().to_owned();
            group.parent_group = parent;
            if let Some(v) = value.get("identity_id") {
                group.identity_id = v.as_i64();
            }
            match store.save_group_with_links(original, &group).await {
                Ok(true) => json!({"ok": true}),
                _ => failure("save_failed"),
            }
        }
        Some("delete_group") => {
            let Some(name) = field(&value, "name", 128) else {
                return failure("invalid_group");
            };
            if !matches!(
                store.is_group_auth_dependency_unresolved(name).await,
                Ok(false)
            ) {
                return failure("unsupported_edit");
            }
            if !matches!(store.list().await, Ok(h) if !h.iter().any(|h| h.group_name.as_deref() == Some(name)))
            {
                return failure("dependent_records");
            }
            match store.delete_group(name).await {
                Ok(true) => json!({"ok": true}),
                _ => failure("dependent_records"),
            }
        }
        Some("save_snippet") => {
            let (Some(name), Some(command)) =
                (field(&value, "name", 128), field(&value, "command", 8192))
            else {
                return failure("invalid_snippet");
            };
            let description = field(&value, "description", 2048)
                .filter(|s| !s.is_empty())
                .map(str::to_owned);
            if let Some(id) = value["id"].as_i64() {
                let Ok(Some(old)) = store.get_snippet(id).await else {
                    return failure("not_found");
                };
                // Preserve desktop variable metadata by refusing edits to
                // parameterized snippets until the variable editor exists.
                if !old.variables.is_empty() {
                    return failure("unsupported_edit");
                }
                let Ok(snippet) = Snippet::new(name, command, description, &old.tags) else {
                    return failure("invalid_snippet");
                };
                match store.update_snippet(id, &snippet).await {
                    Ok(true) => json!({"ok": true}),
                    _ => failure("save_failed"),
                }
            } else {
                let Ok(snippet) = Snippet::new(name, command, description, &[]) else {
                    return failure("invalid_snippet");
                };
                match store.add_snippet(&snippet).await {
                    Ok(id) => json!({"ok": true, "id": id}),
                    Err(_) => failure("save_failed"),
                }
            }
        }
        _ => failure("invalid_operation"),
    }
}

async fn save_password(
    vault: &mut MobileLocalVault,
    backend: &AndroidCredentials,
    editing_id: Option<i64>,
    name: &str,
    username: &str,
    password: &[u8],
) -> Value {
    let Ok(password) = std::str::from_utf8(password) else {
        return failure("invalid_password");
    };
    if password.is_empty()
        || password.len() > 8192
        || password.contains('\0')
        || name.len() > 128
        || username.len() > 256
    {
        return failure("invalid_identity");
    }
    let Ok(mut identity) = NewIdentity::new(name, username, AuthMethod::Password) else {
        return failure("invalid_identity");
    };
    let store = vault.store_mut();
    let scoped = VaultCredentialStore::new(backend, store.vault_id());
    let mut old_refs = Vec::new();
    if let Some(id) = editing_id {
        let Ok(Some(old)) = store.get_identity(id).await else {
            return failure("not_found");
        };
        if old.auth_method != AuthMethod::Password
            || old.key_path.is_some()
            || old.passphrase_secret_ref.is_some()
            || old.certificate_path.is_some()
        {
            return failure("unsupported_identity");
        }
        if let Some(reference) = old.password_secret_ref {
            if scoped.validate_reference(&reference).is_ok() {
                old_refs.push(reference);
            }
        }
        identity.tags = old.tags;
        identity.comment = old.comment;
    }
    let Ok(reference) = scoped.plan_unique_ref("password") else {
        return failure("credential_unavailable");
    };
    let Ok(op_id) = VaultCredentialStore::generate_credential_id() else {
        return failure("credential_unavailable");
    };
    let guard = HostStore::acquire_credential_op_guard(&op_id);
    let record = CredentialOperationRecord {
        operation_id: op_id.clone(),
        vault_id: store.vault_id().as_str().to_owned(),
        target_host_id: None,
        target_identity_id: editing_id,
        operation_type: if editing_id.is_some() {
            "android_rotate_identity"
        } else {
            "android_create_identity"
        }
        .into(),
        old_refs,
        planned_new_refs: vec![reference.clone()],
        phase: CredentialOpPhase::Planned,
        cleanup_status: CredentialCleanupStatus::Pending,
        last_error: None,
        updated_at: std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap_or_default()
            .as_secs() as i64,
    };
    if store.record_credential_operation(&record).await.is_err() {
        return failure("save_failed");
    }
    if scoped.store_planned(&reference, password).is_err() {
        drop(guard);
        let _ = store.reconcile_credential_operations(backend).await;
        return failure("credential_unavailable");
    }
    identity.password_secret_ref = Some(reference);
    let result = if store
        .update_credential_operation_phase(
            &op_id,
            CredentialOpPhase::Staged,
            CredentialCleanupStatus::Pending,
            None,
        )
        .await
        .is_ok()
    {
        store
            .save_identity_with_journal_tx(editing_id, &identity, Some(&op_id), false)
            .await
            .ok()
    } else {
        None
    };
    drop(guard);
    let _ = store.reconcile_credential_operations(backend).await;
    match result {
        Some(id) => json!({"ok": true, "id": id}),
        None => failure("save_failed"),
    }
}

async fn delete_password_identity(
    vault: &mut MobileLocalVault,
    backend: &AndroidCredentials,
    id: i64,
) -> Value {
    let store = vault.store_mut();
    let Ok(Some(identity)) = store.get_identity(id).await else {
        return failure("not_found");
    };
    if identity.auth_method != AuthMethod::Password
        || identity.key_path.is_some()
        || identity.passphrase_secret_ref.is_some()
        || identity.certificate_path.is_some()
    {
        return failure("unsupported_identity");
    }
    // Deletion must not silently detach a host or inherited group login.
    if !matches!(store.list().await, Ok(hosts) if !hosts.iter().any(|h| h.identity_id == Some(id)))
        || !matches!(store.list_groups().await, Ok(groups) if !groups.iter().any(|g| g.identity_id == Some(id) || g.windows_identity_id == Some(id)))
    {
        return failure("dependent_records");
    }
    let scoped = VaultCredentialStore::new(backend, store.vault_id());
    let old_refs = identity
        .password_secret_ref
        .into_iter()
        .filter(|r| scoped.validate_reference(r).is_ok())
        .collect();
    let Ok(op_id) = VaultCredentialStore::generate_credential_id() else {
        return failure("credential_unavailable");
    };
    let guard = HostStore::acquire_credential_op_guard(&op_id);
    let record = CredentialOperationRecord {
        operation_id: op_id.clone(),
        vault_id: store.vault_id().as_str().to_owned(),
        target_host_id: None,
        target_identity_id: Some(id),
        operation_type: "android_delete_identity".into(),
        old_refs,
        planned_new_refs: Vec::new(),
        phase: CredentialOpPhase::Planned,
        cleanup_status: CredentialCleanupStatus::Pending,
        last_error: None,
        updated_at: std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap_or_default()
            .as_secs() as i64,
    };
    if store.record_credential_operation(&record).await.is_err() {
        return failure("save_failed");
    }
    let result = store
        .delete_identity_with_journal_tx(id, Some(&op_id), false)
        .await;
    drop(guard);
    let _ = store.reconcile_credential_operations(backend).await;
    match result {
        Ok(true) => json!({"ok": true}),
        _ => failure("save_failed"),
    }
}

async fn connect_saved(
    vault: &MobileLocalVault,
    backend: &AndroidCredentials,
    token: i64,
    host_id: i64,
    pin: String,
    sftp: bool,
    passphrase: Zeroizing<Vec<u8>>,
) -> Value {
    if !valid_pin(&pin) {
        return failure("verified_pin_required");
    }
    let store = vault.store();
    let Ok(Some(host)) = store.get_host(host_id).await else {
        return failure("not_found");
    };
    if !editable_host(&host) {
        return failure("unsupported_edit");
    }
    let group = if let Some(name) = &host.group_name {
        let Ok(chain) = store.group_chain(name).await else {
            return failure("invalid_group");
        };
        if chain.is_empty() {
            return failure("invalid_group");
        }
        for ancestor in &chain {
            if !matches!(
                store
                    .is_group_auth_dependency_unresolved(&ancestor.name)
                    .await,
                Ok(false)
            ) {
                return failure("credential_unavailable");
            }
        }
        match store.effective_group(name).await {
            Ok(group) => group,
            Err(_) => return failure("invalid_group"),
        }
    } else {
        None
    };
    let Some(id) = host
        .identity_id
        .or_else(|| group.as_ref().and_then(|g| g.identity_id))
    else {
        return failure("identity_required");
    };
    let Ok(Some(identity)) = store.get_identity(id).await else {
        return failure("credential_unavailable");
    };
    let (password, private_key) = if identity.is_imported_ssh_key() {
        if passphrase.is_empty() || passphrase.contains(&0) {
            return failure("passphrase_required");
        }
        let Ok(key) = vault.read_ssh_identity(id).await else {
            return failure("key_unavailable");
        };
        (passphrase, key)
    } else if identity.auth_method == AuthMethod::Password {
        let Some(reference) = identity.password_secret_ref.as_deref() else {
            return failure("credential_unavailable");
        };
        let scoped = VaultCredentialStore::new(backend, store.vault_id());
        let Ok(Some(secret)) = scoped.resolve(reference) else {
            return failure("credential_unavailable");
        };
        (
            Zeroizing::new(secret.expose_secret().as_bytes().to_vec()),
            Zeroizing::new(Vec::new()),
        )
    } else {
        return failure("unsupported_identity");
    };
    let effective = identity.to_identity();
    let Ok(dest) = resolve_effective_destination_with_identity(
        host.destination.host(),
        Some(host.destination.username()),
        Some(host.destination.port().get()),
        group.as_ref(),
        Some(&effective),
    ) else {
        return failure("invalid_host");
    };
    let address = if dest.host().contains(':') {
        format!("[{}]", dest.host())
    } else {
        dest.host().to_owned()
    };
    let target = format!("{}@{}:{}", dest.username(), address, dest.port());
    // Serialize session launch against closeAll. A subsequent lock stops
    // every active SSH session before the UI is discarded.
    let Ok(r) = registry().lock() else {
        return failure("locked");
    };
    if !r
        .worker
        .as_ref()
        .is_some_and(|w| w.token == token && !w.canceled.load(Ordering::Acquire))
    {
        return failure("locked");
    }
    let id = start_ssh_session(target, pin, password, private_key, sftp, 80, 24);
    if id > 0 {
        json!({"ok": true, "session_id": id})
    } else {
        failure("session_unavailable")
    }
}

async fn vault_directory(vault: &MobileLocalVault, root: &std::path::Path) -> Value {
    if vault.store().vault_id().as_str() != shellumi_storage::LEGACY_LOCAL_VAULT_ID {
        return failure("default_required");
    }
    let Ok(entries) = vault.store().list_vault_contexts().await else {
        return failure("inventory_unavailable");
    };
    let entries = entries
        .into_iter()
        .filter(|(_, context)| context.id().as_str() != shellumi_storage::LEGACY_LOCAL_VAULT_ID)
        .map(|(name, context)| {
            let id = context.id().as_str();
            let local = matches!(context.location(), shellumi_core::VaultLocation::Local);
            let state = if local {
                match additional_vault_state(root, id) {
                    Ok(LocalVaultState::Ready) => "ready",
                    Ok(LocalVaultState::Missing | LocalVaultState::Incomplete) => "incomplete",
                    Err(_) => "unavailable",
                }
            } else {
                "remote"
            };
            json!({"id": id, "name": name, "state": state})
        })
        .collect::<Vec<_>>();
    json!({"ok": true, "vaults": entries})
}

async fn select_vault(
    vault: &MobileLocalVault,
    root: &std::path::Path,
    token: i64,
    id: &str,
) -> Value {
    if vault.store().vault_id().as_str() != shellumi_storage::LEGACY_LOCAL_VAULT_ID {
        return failure("default_required");
    }
    let Ok(Some(context)) = vault.store().get_vault_context(id).await else {
        return failure("not_found");
    };
    if !matches!(context.location(), shellumi_core::VaultLocation::Local)
        || additional_vault_state(root, id) != Ok(LocalVaultState::Ready)
    {
        return failure("MissingOrIncomplete");
    }
    let Ok(mut r) = registry().lock() else {
        return failure("locked");
    };
    if !r
        .worker
        .as_ref()
        .is_some_and(|w| w.token == token && !w.canceled.load(Ordering::Acquire))
    {
        return failure("locked");
    }
    let Some(root) = root.to_str() else {
        return failure("invalid_path");
    };
    r.authorized_selection = Some((root.to_owned(), id.to_owned()));
    json!({"ok": true})
}

async fn inventory(vault: &MobileLocalVault) -> Result<Value, shellumi_storage::StorageError> {
    let store = vault.store();
    let hosts = store
        .list()
        .await?
        .into_iter()
        .map(|h| {
            let host = h.destination.host();
            let address = if host.contains(':') {
                format!("[{host}]")
            } else {
                host.to_owned()
            };
            let editable = editable_host(&h);
            let direct = editable && h.group_name.is_none() && h.identity_id.is_none();
            json!({
                "id": h.id, "name": h.name,
                "target": format!("{}@{}:{}", h.destination.username(), address, h.destination.port()),
                "protocol": h.protocol, "group": h.group_name, "direct": direct, "editable": editable, "identity_id": h.identity_id
            })
        })
        .collect::<Vec<_>>();
    let groups = store
        .list_groups()
        .await?
        .into_iter()
        .map(|g| json!({"name": g.name, "parent": g.parent_group, "identity_id": g.identity_id}))
        .collect::<Vec<_>>();
    let identities = store
        .list_identities()
        .await?
        .into_iter()
        .map(|i| json!({"id": i.id, "name": i.name, "username": i.username, "password": i.auth_method == AuthMethod::Password, "portable_key": i.is_imported_ssh_key()}))
        .collect::<Vec<_>>();
    let snippets = store
        .list_snippets()
        .await?
        .into_iter()
        .map(|s| json!({"id": s.id, "name": s.name, "command": s.command, "description": s.description, "editable": s.variables.is_empty()}))
        .collect::<Vec<_>>();
    let workspaces = store
        .list_workspaces()
        .await?
        .into_iter()
        .map(|w| json!({"name": w.name}))
        .collect::<Vec<_>>();
    let tunnels = store
        .list_tunnels()
        .await?
        .into_iter()
        .map(|t| json!({"name": t.name}))
        .collect::<Vec<_>>();
    Ok(json!({
        "ok": true, "hosts": hosts, "groups": groups, "identities": identities,
        "snippets": snippets, "workspaces": workspaces, "tunnels": tunnels
    }))
}

#[no_mangle]
pub extern "system" fn Java_org_shellumi_android_VaultNative_state(
    mut env: JNIEnv,
    _: JClass,
    root: JString,
) -> jstring {
    let state =
        jtext(&mut env, &root).and_then(|root| default_vault_state(&PathBuf::from(root)).ok());
    let state = match state {
        Some(LocalVaultState::Missing) => "missing",
        Some(LocalVaultState::Ready) => "ready",
        Some(LocalVaultState::Incomplete) => "incomplete",
        None => "error",
    };
    jresult(&mut env, state)
}

fn drive_choices(files: Vec<shellumi_core::sync::DriveFileMetadata>) -> Value {
    let mut choices = std::collections::BTreeMap::<String, (String, usize)>::new();
    let mut unsupported = 0usize;
    for file in files {
        let name = file.name;
        let history = if matches!(
            name.as_str(),
            "shellumi_vault.json" | "shellumi_vault_legacy-local.json"
        ) {
            "legacy".to_owned()
        } else if lineage_name(&name) || backup_code(&name).is_some() {
            name
        } else {
            if name.starts_with("shellumi_") {
                unsupported += 1;
            }
            continue;
        };
        let entry = choices.entry(history).or_default();
        entry.1 += 1;
        if let Some(time) = file.modified_time {
            if time > entry.0 {
                entry.0 = time;
            }
        }
    }
    let choices = choices
        .into_iter()
        .map(|(history, (modified, count))| {
            let kind = if backup_code(&history).is_some() {
                "credential"
            } else {
                "history"
            };
            json!({"history": history, "kind": kind, "modified": modified, "count": count})
        })
        .collect::<Vec<_>>();
    json!({"ok": true, "backups": choices, "unsupported": unsupported})
}

#[no_mangle]
pub extern "system" fn Java_org_shellumi_android_VaultNative_listDriveBackups(
    mut env: JNIEnv,
    _: JClass,
    backend: JObject,
    access: JByteArray,
) -> jstring {
    let Ok(backend) = AndroidCredentials::new(&mut env, backend) else {
        return reply(&mut env, failure("drive_unavailable"));
    };
    let Ok(access) = env.convert_byte_array(access) else {
        return reply(&mut env, failure("drive_unavailable"));
    };
    let access = Zeroizing::new(access);
    let Ok(token) = std::str::from_utf8(&access) else {
        return reply(&mut env, failure("drive_unavailable"));
    };
    if token.is_empty() || token.len() > 8192 {
        return reply(&mut env, failure("drive_unavailable"));
    }
    let client = shellumi_core::sync::GoogleDriveSyncClient::new(
        DriveReadTransport::new(&backend, None),
        "android",
    );
    let value = match client.list_vault_files(token) {
        Ok(files) => drive_choices(files),
        Err(_) => failure("drive_unavailable"),
    };
    reply(&mut env, value)
}

async fn restore_from_drive(
    root: &std::path::Path,
    backend: &AndroidCredentials,
    access: &[u8],
    history: &str,
    code: &str,
    password: &str,
) -> Result<(MobileLocalVault, String), MobileVaultError> {
    let token = std::str::from_utf8(access).map_err(|_| MobileVaultError::InvalidBackup)?;
    let client = shellumi_core::sync::GoogleDriveSyncClient::new(
        DriveReadTransport::new(backend, Some(history.to_owned())),
        "android",
    );
    if let Some(expected) = backup_code(history) {
        if expected != code {
            return Err(MobileVaultError::InvalidBackup);
        }
        let id = shellumi_core::VaultId::new(shellumi_storage::LEGACY_LOCAL_VAULT_ID)
            .map_err(|_| MobileVaultError::InvalidVaultId)?;
        let (snapshot, _) = client
            .download_credential_backup(token, &id, password, code)
            .map_err(|_| MobileVaultError::InvalidBackup)?;
        let bytes = serde_json::to_vec(&snapshot).map_err(|_| MobileVaultError::InvalidBackup)?;
        MobileLocalVault::restore_default_snapshot(root, &bytes, password, code, backend).await
    } else {
        MobileLocalVault::restore_drive_default(root, &client, token, password).await
    }
}

#[no_mangle]
pub extern "system" fn Java_org_shellumi_android_VaultNative_openNative(
    mut env: JNIEnv,
    _: JClass,
    root: JString,
    name: JString,
    password: JByteArray,
    create: jboolean,
    expected_epoch: jlong,
    backend: JObject,
    selected_id: JString,
    backup: JByteArray,
    publication: JString,
    drive_access: JByteArray,
    drive_history: JString,
    drive_code: JString,
) -> jstring {
    let Ok(drive_access) = env.convert_byte_array(drive_access) else {
        return reply(&mut env, failure("drive_unavailable"));
    };
    let drive_access = Zeroizing::new(drive_access);
    let Some(drive_history) = jtext(&mut env, &drive_history).filter(|s| s.len() <= 128) else {
        return reply(&mut env, failure("InvalidBackup"));
    };
    let Some(drive_code) = jtext(&mut env, &drive_code).filter(|s| s.len() <= 64) else {
        return reply(&mut env, failure("InvalidBackup"));
    };
    if drive_access.len() > 8192
        || (drive_access.is_empty() != drive_history.is_empty())
        || (!drive_history.is_empty()
            && (create != JNI_TRUE
                || !(drive_history == "legacy"
                    || lineage_name(&drive_history)
                    || backup_code(&drive_history).is_some())))
        || (!drive_code.is_empty() && backup_code(&drive_history) != Some(drive_code.as_str()))
    {
        return reply(&mut env, failure("InvalidBackup"));
    }
    let Ok(backup) = env.convert_byte_array(backup) else {
        return reply(&mut env, failure("InvalidBackup"));
    };
    let Some(publication) = jtext(&mut env, &publication).filter(|s| s.len() <= 64) else {
        return reply(&mut env, failure("InvalidBackup"));
    };
    if backup.len() > 16 * 1024 * 1024
        || (backup.is_empty() != publication.is_empty())
        || (!backup.is_empty() && (create != JNI_TRUE || !drive_access.is_empty()))
    {
        return reply(&mut env, failure("InvalidBackup"));
    }
    let Some(selected_id) = jtext(&mut env, &selected_id) else {
        return reply(&mut env, failure("invalid_vault"));
    };
    let Ok(backend) = AndroidCredentials::new(&mut env, backend) else {
        return reply(&mut env, failure("credential_unavailable"));
    };
    let Some(root) = jtext(&mut env, &root) else {
        return reply(&mut env, failure("invalid_path"));
    };
    let Some(name) = jtext(&mut env, &name) else {
        return reply(&mut env, failure("invalid_name"));
    };
    let Ok(password) = env.convert_byte_array(password) else {
        return reply(&mut env, failure("invalid_password"));
    };
    let password = Zeroizing::new(password);
    if password.len() > 1024 {
        return reply(&mut env, failure("invalid_password"));
    }
    let (tx, rx) = mpsc::channel::<Request>();
    let (open_tx, open_rx) = mpsc::channel::<Value>();
    let canceled = Arc::new(AtomicBool::new(false));
    let done = Arc::new(AtomicBool::new(false));
    let token;
    {
        let Ok(mut r) = registry().lock() else {
            return reply(&mut env, failure("worker_unavailable"));
        };
        if r.epoch != expected_epoch {
            return reply(&mut env, failure("locked"));
        }
        if r.worker
            .as_ref()
            .is_some_and(|w| !w.done.load(Ordering::Acquire))
        {
            return reply(&mut env, failure("vault_busy"));
        }
        if !selected_id.is_empty() {
            if create == JNI_TRUE
                || r.authorized_selection.as_ref() != Some(&(root.clone(), selected_id.clone()))
            {
                return reply(&mut env, failure("invalid_vault"));
            }
        } else {
            r.authorized_selection = None;
        }
        let Some(next) = r.last_token.checked_add(1) else {
            return reply(&mut env, failure("worker_unavailable"));
        };
        r.last_token = next;
        token = next;
        let worker_cancel = canceled.clone();
        let worker_done = done.clone();
        let spawned = thread::Builder::new()
            .name("shellumi-vault".into())
            .spawn(move || {
                // Mark done even if an unexpected worker panic unwinds.
                struct Finish(Arc<AtomicBool>);
                impl Drop for Finish {
                    fn drop(&mut self) {
                        self.0.store(true, Ordering::Release);
                    }
                }
                let _finish = Finish(worker_done);
                let Ok(runtime) = tokio::runtime::Builder::new_current_thread()
                    .enable_all()
                    .build()
                else {
                    let _ = open_tx.send(failure("worker_unavailable"));
                    return;
                };
                let root = PathBuf::from(root);
                let result = match std::str::from_utf8(&password) {
                    Ok(password) if !drive_access.is_empty() => runtime
                        .block_on(restore_from_drive(
                            &root,
                            &backend,
                            &drive_access,
                            &drive_history,
                            &drive_code,
                            password,
                        ))
                        .map(|(vault, code)| (vault, Some(code))),
                    Ok(password) if !backup.is_empty() => runtime
                        .block_on(MobileLocalVault::restore_default_snapshot(
                            &root,
                            &backup,
                            password,
                            &publication,
                            &backend,
                        ))
                        .map(|(vault, code)| (vault, Some(code))),
                    Ok(password) if create == JNI_TRUE => runtime
                        .block_on(MobileLocalVault::create_default(&root, &name, password))
                        .map(|vault| (vault, None)),
                    Ok(password) if selected_id.is_empty() => runtime
                        .block_on(MobileLocalVault::unlock_default(&root, password))
                        .map(|vault| (vault, None)),
                    Ok(password) => runtime
                        .block_on(MobileLocalVault::unlock_additional(
                            &root,
                            &selected_id,
                            password,
                        ))
                        .map(|vault| (vault, None)),
                    Err(_) => {
                        let _ = open_tx.send(failure("invalid_password"));
                        return;
                    }
                };
                drop(password);
                drop(drive_access);
                drop(backup);
                let (mut vault, recovery_code) = match result {
                    Ok(result) => result,
                    Err(error) => {
                        let _ = open_tx.send(failure(&format!("{error:?}")));
                        return;
                    }
                };
                let _ = runtime.block_on(vault.store().reconcile_credential_operations(&backend));
                if worker_cancel.load(Ordering::Acquire) {
                    let _ = open_tx.send(failure("locked"));
                    let _ = runtime.block_on(vault.lock());
                    return;
                }
                if open_tx
                    .send(json!({"ok": true, "token": token, "recovery_code": recovery_code}))
                    .is_err()
                {
                    let _ = runtime.block_on(vault.lock());
                    return;
                }
                while let Ok(request) = rx.recv() {
                    if worker_cancel.load(Ordering::Acquire) {
                        break;
                    }
                    match request {
                        Request::Inventory(tx) => {
                            let value = runtime
                                .block_on(inventory(&vault))
                                .unwrap_or_else(|_| failure("inventory_unavailable"));
                            let _ = tx.send(value);
                        }
                        Request::AddSsh(name, target, tx) => {
                            let value = match parse_quick_connect_target(&target) {
                                Ok(destination) if !name.trim().is_empty() && name.len() <= 128 => {
                                    match runtime.block_on(vault.store_mut().add(
                                        &name,
                                        &destination,
                                        None,
                                        &[],
                                        None,
                                        None,
                                    )) {
                                        Ok(id) => json!({"ok": true, "id": id}),
                                        Err(_) => failure("save_failed"),
                                    }
                                }
                                _ => failure("invalid_host"),
                            };
                            let _ = tx.send(value);
                        }
                        Request::Mutate(value, tx) => {
                            let result = runtime.block_on(mutate(&mut vault, value));
                            let _ = tx.send(result);
                        }
                        Request::SavePassword(id, name, username, password, tx) => {
                            let result = runtime.block_on(save_password(
                                &mut vault, &backend, id, &name, &username, &password,
                            ));
                            let _ = tx.send(result);
                        }
                        Request::DeleteIdentity(id, tx) => {
                            let result = runtime
                                .block_on(delete_password_identity(&mut vault, &backend, id));
                            let _ = tx.send(result);
                        }
                        Request::ConnectSaved(host, pin, sftp, passphrase, tx) => {
                            let result = runtime.block_on(connect_saved(
                                &vault, &backend, token, host, pin, sftp, passphrase,
                            ));
                            let _ = tx.send(result);
                        }
                        Request::ImportKey(name, user, fingerprint, armored, tx) => {
                            let result = match runtime.block_on(vault.import_ssh_identity(
                                &name,
                                &user,
                                &fingerprint,
                                &armored,
                            )) {
                                Ok(id) => json!({"ok": true, "id": id}),
                                Err(_) => failure("invalid_key"),
                            };
                            let _ = tx.send(result);
                        }
                        Request::CreateVault(name, password, tx) => {
                            let result = match std::str::from_utf8(&password) {
                                Ok(password) => match runtime
                                    .block_on(vault.create_additional(&root, &name, password))
                                {
                                    Ok(id) => json!({"ok": true, "id": id}),
                                    Err(e) => failure(&format!("{e:?}")),
                                },
                                Err(_) => failure("invalid_password"),
                            };
                            let _ = tx.send(result);
                        }
                        Request::RecoveryCode(password, tx) => {
                            let result = match std::str::from_utf8(&password) {
                                Ok(password) => match vault.generate_recovery_code(&root, password)
                                {
                                    Ok(code) => json!({"ok": true, "code": code.as_str()}),
                                    Err(error) => failure(&format!("{error:?}")),
                                },
                                Err(_) => failure("invalid_password"),
                            };
                            let _ = tx.send(result);
                        }
                        Request::ExportBackup(password, tx) => {
                            let result = match std::str::from_utf8(&password) {
                                Ok(password) => match runtime
                                    .block_on(vault.export_recovery_snapshot(password, &backend))
                                {
                                    Ok((bytes, code)) => match String::from_utf8(bytes) {
                                        Ok(snapshot) => {
                                            json!({"ok": true, "snapshot": snapshot, "code": code})
                                        }
                                        Err(_) => failure("InvalidBackup"),
                                    },
                                    Err(error) => failure(&format!("{error:?}")),
                                },
                                Err(_) => failure("invalid_password"),
                            };
                            let _ = tx.send(result);
                        }
                        Request::VaultDirectory(tx) => {
                            let _ = tx.send(runtime.block_on(vault_directory(&vault, &root)));
                        }
                        Request::SelectVault(id, tx) => {
                            let _ =
                                tx.send(runtime.block_on(select_vault(&vault, &root, token, &id)));
                        }
                        Request::Stop => break,
                    }
                }
                let _ = runtime.block_on(vault.lock());
            });
        if spawned.is_err() {
            return reply(&mut env, failure("worker_unavailable"));
        }
        r.worker = Some(Worker {
            token,
            tx,
            canceled,
            done,
        });
    }
    let value = open_rx
        .recv()
        .unwrap_or_else(|_| failure("worker_unavailable"));
    if value["ok"] == true && !worker_current(token) {
        return reply(&mut env, failure("locked"));
    }
    reply(&mut env, value)
}

fn request(token: i64, make: impl FnOnce(Reply) -> Request) -> Value {
    let (tx, rx) = mpsc::channel();
    {
        let Ok(r) = registry().lock() else {
            return failure("worker_unavailable");
        };
        let Some(worker) = r.worker.as_ref().filter(|w| {
            w.token == token
                && !w.canceled.load(Ordering::Acquire)
                && !w.done.load(Ordering::Acquire)
        }) else {
            return failure("locked");
        };
        if worker.tx.send(make(tx)).is_err() {
            return failure("locked");
        }
    }
    let value = rx.recv().unwrap_or_else(|_| failure("locked"));
    if worker_current(token) {
        value
    } else {
        failure("locked")
    }
}

#[no_mangle]
pub extern "system" fn Java_org_shellumi_android_VaultNative_inventory(
    mut env: JNIEnv,
    _: JClass,
    token: jlong,
) -> jstring {
    reply(&mut env, request(token, Request::Inventory))
}

#[no_mangle]
pub extern "system" fn Java_org_shellumi_android_VaultNative_addSsh(
    mut env: JNIEnv,
    _: JClass,
    token: jlong,
    name: JString,
    target: JString,
) -> jstring {
    let Some(name) = jtext(&mut env, &name) else {
        return reply(&mut env, failure("invalid_host"));
    };
    let Some(target) = jtext(&mut env, &target) else {
        return reply(&mut env, failure("invalid_host"));
    };
    if target.len() > 1024 {
        return reply(&mut env, failure("invalid_host"));
    }
    reply(
        &mut env,
        request(token, |tx| Request::AddSsh(name, target, tx)),
    )
}

#[no_mangle]
pub extern "system" fn Java_org_shellumi_android_VaultNative_closeAll(_: JNIEnv, _: JClass) {
    if let Ok(mut r) = registry().lock() {
        r.epoch = r.epoch.wrapping_add(1);
        r.authorized_selection = None;
        if let Some(worker) = &r.worker {
            worker.canceled.store(true, Ordering::Release);
            let _ = worker.tx.send(Request::Stop);
        }
    }
}

#[no_mangle]
pub extern "system" fn Java_org_shellumi_android_VaultNative_epoch(_: JNIEnv, _: JClass) -> jlong {
    registry().lock().map(|r| r.epoch).unwrap_or(-1)
}

#[no_mangle]
pub extern "system" fn Java_org_shellumi_android_VaultNative_mutate(
    mut env: JNIEnv,
    _: JClass,
    token: jlong,
    payload: JString,
) -> jstring {
    let Some(payload) = jtext(&mut env, &payload).filter(|s| s.len() <= 32768) else {
        return reply(&mut env, failure("invalid_operation"));
    };
    let Ok(value) = serde_json::from_str::<Value>(&payload) else {
        return reply(&mut env, failure("invalid_operation"));
    };
    reply(&mut env, request(token, |tx| Request::Mutate(value, tx)))
}

#[no_mangle]
pub extern "system" fn Java_org_shellumi_android_VaultNative_savePassword(
    mut env: JNIEnv,
    _: JClass,
    token: jlong,
    editing_id: jlong,
    name: JString,
    username: JString,
    password: JByteArray,
) -> jstring {
    let (Some(name), Some(username), Ok(password)) = (
        jtext(&mut env, &name),
        jtext(&mut env, &username),
        env.convert_byte_array(password),
    ) else {
        return reply(&mut env, failure("invalid_identity"));
    };
    let password = Zeroizing::new(password);
    if password.len() > 8192 {
        return reply(&mut env, failure("invalid_password"));
    }
    reply(
        &mut env,
        request(token, |tx| {
            Request::SavePassword(
                (editing_id > 0).then_some(editing_id),
                name,
                username,
                password,
                tx,
            )
        }),
    )
}

#[no_mangle]
pub extern "system" fn Java_org_shellumi_android_VaultNative_connectSaved(
    mut env: JNIEnv,
    _: JClass,
    token: jlong,
    host_id: jlong,
    pin: JString,
    sftp: jboolean,
    passphrase: JByteArray,
) -> jstring {
    let Ok(passphrase) = env.convert_byte_array(passphrase) else {
        return reply(&mut env, failure("invalid_password"));
    };
    let passphrase = Zeroizing::new(passphrase);
    if passphrase.len() > 8192 {
        return reply(&mut env, failure("invalid_password"));
    }
    let Some(pin) = jtext(&mut env, &pin).filter(|s| s.len() <= 128) else {
        return reply(&mut env, failure("verified_pin_required"));
    };
    reply(
        &mut env,
        request(token, |tx| {
            Request::ConnectSaved(host_id, pin, sftp == JNI_TRUE, passphrase, tx)
        }),
    )
}

#[no_mangle]
pub extern "system" fn Java_org_shellumi_android_VaultNative_vaultDirectory(
    mut env: JNIEnv,
    _: JClass,
    token: jlong,
) -> jstring {
    reply(&mut env, request(token, Request::VaultDirectory))
}

#[no_mangle]
pub extern "system" fn Java_org_shellumi_android_VaultNative_createVault(
    mut env: JNIEnv,
    _: JClass,
    token: jlong,
    name: JString,
    password: JByteArray,
) -> jstring {
    let Some(name) = jtext(&mut env, &name).filter(|s| s.len() <= 128) else {
        return reply(&mut env, failure("invalid_name"));
    };
    let Ok(password) = env.convert_byte_array(password) else {
        return reply(&mut env, failure("invalid_password"));
    };
    let password = Zeroizing::new(password);
    if password.len() > 1024 {
        return reply(&mut env, failure("invalid_password"));
    }
    reply(
        &mut env,
        request(token, |tx| Request::CreateVault(name, password, tx)),
    )
}

#[no_mangle]
pub extern "system" fn Java_org_shellumi_android_VaultNative_selectVault(
    mut env: JNIEnv,
    _: JClass,
    token: jlong,
    id: JString,
) -> jstring {
    let Some(id) = jtext(&mut env, &id).filter(|s| s.len() <= 128) else {
        return reply(&mut env, failure("invalid_vault"));
    };
    let result = request(token, |tx| Request::SelectVault(id, tx));
    if result["ok"] == true {
        if let Ok(mut r) = registry().lock() {
            if let Some(w) = r
                .worker
                .as_ref()
                .filter(|w| w.token == token && !w.canceled.load(Ordering::Acquire))
            {
                w.canceled.store(true, Ordering::Release);
                let _ = w.tx.send(Request::Stop);
                r.epoch = r.epoch.wrapping_add(1);
            } else {
                return reply(&mut env, failure("locked"));
            }
        } else {
            return reply(&mut env, failure("locked"));
        }
        // Stop sessions before exposing another vault.
        crate::stop_all_sessions();
    }
    reply(&mut env, result)
}

#[no_mangle]
pub extern "system" fn Java_org_shellumi_android_VaultNative_deleteIdentity(
    mut env: JNIEnv,
    _: JClass,
    token: jlong,
    id: jlong,
) -> jstring {
    reply(
        &mut env,
        request(token, |tx| Request::DeleteIdentity(id, tx)),
    )
}

#[no_mangle]
pub extern "system" fn Java_org_shellumi_android_VaultNative_recoveryCode(
    mut env: JNIEnv,
    _: JClass,
    token: jlong,
    password: JByteArray,
) -> jstring {
    let Ok(password) = env.convert_byte_array(password) else {
        return reply(&mut env, failure("invalid_password"));
    };
    let password = Zeroizing::new(password);
    if password.len() > 1024 {
        return reply(&mut env, failure("invalid_password"));
    }
    reply(
        &mut env,
        request(token, |tx| Request::RecoveryCode(password, tx)),
    )
}

#[no_mangle]
pub extern "system" fn Java_org_shellumi_android_VaultNative_inspectSshKey(
    mut env: JNIEnv,
    _: JClass,
    armored: JByteArray,
) -> jstring {
    let Ok(bytes) = env.convert_byte_array(armored) else {
        return reply(&mut env, failure("invalid_key"));
    };
    let bytes = Zeroizing::new(bytes);
    let value = match shellumi_core::vault_ssh_key::inspect_encrypted_ssh_key(&bytes) {
        Ok(info) => json!({"ok": true, "fingerprint": info.fingerprint}),
        Err(_) => failure("invalid_key"),
    };
    reply(&mut env, value)
}

#[no_mangle]
pub extern "system" fn Java_org_shellumi_android_VaultNative_importSshKey(
    mut env: JNIEnv,
    _: JClass,
    token: jlong,
    name: JString,
    user: JString,
    fingerprint: JString,
    armored: JByteArray,
) -> jstring {
    let (Some(name), Some(user), Some(fingerprint), Ok(bytes)) = (
        jtext(&mut env, &name),
        jtext(&mut env, &user),
        jtext(&mut env, &fingerprint),
        env.convert_byte_array(armored),
    ) else {
        return reply(&mut env, failure("invalid_key"));
    };
    let bytes = Zeroizing::new(bytes);
    if name.len() > 128
        || user.len() > 256
        || fingerprint.len() > 128
        || bytes.len() > shellumi_core::vault_ssh_key::MAX_ARMORED_KEY_BYTES
    {
        return reply(&mut env, failure("invalid_key"));
    }
    reply(
        &mut env,
        request(token, |tx| {
            Request::ImportKey(name, user, fingerprint, bytes, tx)
        }),
    )
}

#[no_mangle]
pub extern "system" fn Java_org_shellumi_android_VaultNative_exportBackup(
    mut env: JNIEnv,
    _: JClass,
    token: jlong,
    password: JByteArray,
) -> jstring {
    let Ok(password) = env.convert_byte_array(password) else {
        return reply(&mut env, failure("invalid_password"));
    };
    let password = Zeroizing::new(password);
    if password.len() > 1024 {
        return reply(&mut env, failure("invalid_password"));
    }
    reply(
        &mut env,
        request(token, |tx| Request::ExportBackup(password, tx)),
    )
}
