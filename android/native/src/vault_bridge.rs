//! JNI bridge to the desktop-compatible vault. A single worker owns the
//! database connection; Java receives opaque tokens, never the DEK.
use crate::{jresult, jtext};
use jni::{
    objects::{JByteArray, JClass, JString},
    sys::{jboolean, jlong, jstring, JNI_TRUE},
    JNIEnv,
};
use serde_json::{json, Value};
use shellumi_core::{parse_quick_connect_target, HostGroup, Snippet};
use shellumi_storage::mobile_vault::{default_vault_state, LocalVaultState, MobileLocalVault};
use shellumi_storage::SavedHost;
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
        && h.identity_id.is_none()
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
            if let Some(group) = group {
                if group.len() > 128 || !matches!(store.get_group(group).await, Ok(Some(_))) {
                    return failure("invalid_group");
                }
            }
            if let Some(id) = value["id"].as_i64() {
                let Ok(Some(old)) = store.get_host(id).await else {
                    return failure("not_found");
                };
                if !editable_host(&old) {
                    return failure("unsupported_edit");
                }
                match store
                    .update_full(
                        id, name, &dest, group, &old.tags, None, None, "ssh", None, None,
                    )
                    .await
                {
                    Ok(true) => json!({"ok": true}),
                    _ => failure("save_failed"),
                }
            } else {
                match store.add(name, &dest, group, &[], None, None).await {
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
            let direct = h.protocol == "ssh"
                && h.group_name.is_none()
                && h.identity_id.is_none()
                && h.jump_host.is_none()
                && h.startup_snippet_id.is_none()
                && h.protocol_config.is_none()
                && !h.auth_dependency_unresolved;
            json!({
                "id": h.id, "name": h.name,
                "target": format!("{}@{}:{}", h.destination.username(), address, h.destination.port()),
                "protocol": h.protocol, "group": h.group_name, "direct": direct, "editable": editable
            })
        })
        .collect::<Vec<_>>();
    let groups = store
        .list_groups()
        .await?
        .into_iter()
        .map(|g| json!({"name": g.name, "parent": g.parent_group}))
        .collect::<Vec<_>>();
    let identities = store
        .list_identities()
        .await?
        .into_iter()
        .map(|i| json!({"name": i.name, "username": i.username}))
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

#[no_mangle]
pub extern "system" fn Java_org_shellumi_android_VaultNative_open(
    mut env: JNIEnv,
    _: JClass,
    root: JString,
    name: JString,
    password: JByteArray,
    create: jboolean,
    expected_epoch: jlong,
) -> jstring {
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
                    Ok(password) if create == JNI_TRUE => {
                        runtime.block_on(MobileLocalVault::create_default(&root, &name, password))
                    }
                    Ok(password) => {
                        runtime.block_on(MobileLocalVault::unlock_default(&root, password))
                    }
                    Err(_) => {
                        let _ = open_tx.send(failure("invalid_password"));
                        return;
                    }
                };
                drop(password);
                let mut vault = match result {
                    Ok(vault) => vault,
                    Err(error) => {
                        let _ = open_tx.send(failure(&format!("{error:?}")));
                        return;
                    }
                };
                if worker_cancel.load(Ordering::Acquire) {
                    let _ = open_tx.send(failure("locked"));
                    let _ = runtime.block_on(vault.lock());
                    return;
                }
                if open_tx.send(json!({"ok": true, "token": token})).is_err() {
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
