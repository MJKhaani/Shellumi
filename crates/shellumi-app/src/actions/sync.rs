//! Sync actions.
use super::*;

/// The ordinary Drive consent applies to the selected encrypted vault, not
/// to separate classes of data. Always publish the credential-capable format.
async fn export_for_drive(
    store: &HostStore,
    passphrase: &str,
    device_id: &str,
    key: Option<&shellumi_core::VaultKey>,
) -> Result<shellumi_core::SyncVault, String> {
    let key = key.ok_or("Unlock this vault before syncing it.")?;
    let snapshot = store
        .export_vault_with_passwords(passphrase, device_id, key)
        .await
        .map_err(|e| e.to_string())?;
    if snapshot.key_envelope.is_none() {
        return Err("This vault has no portable unlock envelope. Set a vault recovery password before syncing.".into());
    }
    Ok(snapshot)
}

static DRIVE_SYNC_LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());

use shellumi_core::sync::{HttpRequest, HttpResponse, HttpTransport, SyncError};
use std::sync::{
    atomic::{AtomicBool, Ordering},
    Arc,
};

type RegisteredDrivePermit = (String, String, std::sync::Weak<AtomicBool>);
static AUTOMATIC_DRIVE_PERMITS: std::sync::Mutex<Vec<RegisteredDrivePermit>> =
    std::sync::Mutex::new(Vec::new());

#[derive(Clone)]
struct AutomaticDrivePermit {
    cancel: Arc<AtomicBool>,
    device_database: String,
    vault: String,
}

impl AutomaticDrivePermit {
    fn check(&self) -> Result<(), SyncError> {
        if self.cancel.load(Ordering::Acquire)
            || crate::app_appearance::load_device_preferences(&self.device_database)
                .ok()
                .and_then(|prefs| prefs.drive_auto_sync_interval(&self.vault))
                .is_none()
        {
            return Err(SyncError::Api(
                "Automatic Google Drive sync stopped.".into(),
            ));
        }
        Ok(())
    }
}

struct GuardedDriveTransport {
    inner: SystemHttpTransport,
    automatic: Option<AutomaticDrivePermit>,
}

impl HttpTransport for GuardedDriveTransport {
    fn send(&self, request: HttpRequest) -> Result<HttpResponse, SyncError> {
        if let Some(permit) = &self.automatic {
            permit.check()?;
        }
        self.inner.send(request)
    }
}

fn scope_default_drive_client<T: shellumi_core::sync::HttpTransport>(
    client: GoogleDriveSyncClient<T>,
    root: &std::path::Path,
    vault: &str,
) -> Result<GoogleDriveSyncClient<T>, String> {
    if vault != shellumi_storage::LEGACY_LOCAL_VAULT_ID {
        return Ok(client);
    }
    let manifest = root
        .join("vault_manifests")
        .join(format!("{vault}.manifest.json"));
    let lineage = shellumi_core::VaultManifest::load_from_path(&manifest)
        .map_err(|_| "Could not read the Default Vault’s Drive backup settings.".to_string())?
        .drive_default_lineage;
    Ok(client.with_default_lineage(lineage))
}

// Only call from the blocking worker after checking the vault's persisted
// consent. Keychain access and OAuth refresh can perform blocking I/O.
fn prepare_drive_auth<T: HttpTransport>(
    transport: T,
) -> Result<(GoogleDriveSyncClient<T>, zeroize::Zeroizing<String>), String> {
    let store = shellumi_core::default_credential_store();
    let config = shellumi_core::sync::resolve_google_oauth_config(store.as_ref(), None)
        .map_err(|_| "Could not read Google Drive OAuth configuration.".to_string())?
        .ok_or_else(|| "Connect Google Drive in Settings before synchronizing.".to_string())?;
    if config.client_secret.is_none() {
        return Err("Google Desktop OAuth client secret is missing. Use an official build or configure the matching client ID and secret in Settings.".into());
    }
    let client = GoogleDriveSyncClient::new(transport, &config.client_id)
        .with_client_secret(config.client_secret);
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs();
    let token =
        shellumi_core::sync::OAuthTokenBundle::resolve_valid_token(store.as_ref(), &client, now)
            .map_err(|_| {
                "Google Drive authentication failed. Reauthenticate in Settings.".to_string()
            })?;
    Ok((client, zeroize::Zeroizing::new(token)))
}

impl Shellumi {
    /// Vault lock and opt-out apply across windows of this application.
    pub(crate) fn stop_automatic_drive_in_windows(&self, vault: &str, all_vaults: bool) {
        let Some(registry) = self.registry_db_path() else {
            return;
        };
        let Ok(mut permits) = AUTOMATIC_DRIVE_PERMITS.lock() else {
            tracing::warn!("Could not access automatic Drive cancellation registry");
            return;
        };
        permits.retain(|(path, id, weak)| {
            let Some(token) = weak.upgrade() else {
                return false;
            };
            if *path == registry && (all_vaults || id == vault) {
                token.store(true, Ordering::Release);
            }
            true
        });
    }

    pub(crate) fn select_conflict_item(&mut self, idx: usize, cx: &mut Context<Self>) {
        if let Some(modal) = &mut self.conflict_modal {
            if idx < modal.items.len() {
                modal.selected_index = idx;
                cx.notify();
            }
        }
    }

    pub(crate) fn set_conflict_choice(
        &mut self,
        choice: ConflictResolutionChoice,
        cx: &mut Context<Self>,
    ) {
        if let Some(modal) = &mut self.conflict_modal {
            let idx = modal.selected_index;
            if idx < modal.resolutions.len() {
                modal.resolutions[idx] = Some(choice);
                cx.notify();
            }
        }
    }

    pub(crate) fn dismiss_conflict_modal(&mut self, cx: &mut Context<Self>) {
        self.conflict_modal = None;
        cx.notify();
    }

    pub(crate) fn apply_conflict_resolutions(&mut self, cx: &mut Context<Self>) {
        if self.drive_sync_in_progress {
            return;
        }
        let Some(resolutions) = self
            .conflict_modal
            .as_ref()
            .and_then(ConflictModalState::reviewed_resolutions)
        else {
            return;
        };
        let Some(modal) = self.conflict_modal.take() else {
            return;
        };
        if modal.vault_id != self.active_vault_id {
            self.sync_status = AppSyncStatus::Error(
                "Select the vault whose conflicts were reviewed before applying choices.".into(),
            );
            cx.notify();
            return;
        }
        let Some(context) = modal
            .items
            .first()
            .and_then(|item| item.revision_context.clone())
        else {
            self.sync_status =
                AppSyncStatus::Error("Refresh cloud conflicts before applying choices.".into());
            cx.notify();
            return;
        };
        let Some(registry_path) = self.registry_db_path() else {
            return;
        };
        let vault_id = self.active_vault_id.clone();
        let Some(path) = self.active_vault_db_path() else {
            self.sync_status = AppSyncStatus::Error("Database not open.".into());
            cx.notify();
            return;
        };

        let passphrase = match std::env::var("SHELLUMI_VAULT_PASSPHRASE") {
            Ok(value) if value.chars().count() >= 8 => shellumi_core::SecretString::new(value),
            _ => {
                if let Some(key) = self.active_vault_key() {
                    shellumi_core::SecretString::new(hex::encode(key.expose_bytes()))
                } else {
                    self.sync_status = AppSyncStatus::Error(
                        "Vault must be unlocked with a valid encryption key before syncing.".into(),
                    );
                    cx.notify();
                    return;
                }
            }
        };
        let active_key = self.active_vault_key();
        let default_key = self.vault_key_for(shellumi_storage::LEGACY_LOCAL_VAULT_ID);

        let sync_scope = self.current_vault_scope();
        self.drive_sync_in_progress = true;
        self.sync_status = AppSyncStatus::Syncing;
        cx.notify();
        let task = cx.background_executor().spawn(async move {
            let _drive_guard = DRIVE_SYNC_LOCK
                .try_lock()
                .map_err(|_| "Another Google Drive operation is in progress.".to_string())?;
            let device_id = match std::env::var("SHELLUMI_DEVICE_ID") {
                Ok(value) if !value.trim().is_empty() && value != "desktop-app" => value,
                _ => crate::data_path::drive_device_id(&crate::data_path::resolve_root_dir(
                    std::path::Path::new(&registry_path),
                ))?,
            };
            let runtime = tokio::runtime::Builder::new_current_thread()
                .build()
                .map_err(|e| e.to_string())?;
            runtime.block_on(async {
                let mut store = HostStore::open_with_key(&path, active_key.as_ref())
                    .await
                    .map_err(|e| e.to_string())?;
                let scoped = shellumi_core::VaultId::new(&vault_id).map_err(|e| e.to_string())?;
                store.set_vault_id(scoped.clone());
                let key = default_key
                    .as_ref()
                    .ok_or("Unlock the default registry before resolving Drive conflicts.")?;
                let registry = HostStore::open_with_key(&registry_path, Some(key))
                    .await
                    .map_err(|e| e.to_string())?;
                if !registry
                    .is_vault_sync_enabled(&vault_id)
                    .await
                    .map_err(|e| e.to_string())?
                {
                    return Err(
                        "Google Drive consent was disabled before conflict resolution.".into(),
                    );
                }
                let directory = registry
                    .build_vault_directory()
                    .await
                    .map_err(|e| e.to_string())?;
                registry
                    .save_vault_directory_from_model(
                        &shellumi_core::VaultId::new(shellumi_storage::LEGACY_LOCAL_VAULT_ID)
                            .map_err(|e| e.to_string())?,
                        key,
                        &directory,
                    )
                    .await
                    .map_err(|e| e.to_string())?;
                let local_vault = export_for_drive(
                    &store,
                    passphrase.expose_secret(),
                    &device_id,
                    active_key.as_ref(),
                )
                .await?;
                let (client, token) = prepare_drive_auth(SystemHttpTransport::new())?;
                let client = scope_default_drive_client(
                    client,
                    &crate::data_path::resolve_root_dir(std::path::Path::new(&registry_path)),
                    &local_vault.vault_id,
                )?;
                let cycle_result = shellumi_core::execute_cloud_vault_sync_bound(
                    &client,
                    token.as_str(),
                    &local_vault,
                    passphrase.expose_secret(),
                    &shellumi_core::CloudConflictResolution {
                        context,
                        choices: resolutions,
                    },
                )
                .map_err(|e| e.to_string())?;

                match cycle_result {
                    SyncCycleResult::AlreadySynchronized => Ok(()),
                    SyncCycleResult::Success {
                        merged_records,
                        report,
                    } => {
                        let mut write_store = HostStore::open_with_key(&path, active_key.as_ref())
                            .await
                            .map_err(|e| e.to_string())?;
                        write_store.set_vault_id(scoped.clone());
                        let merged_vault = report.synchronized_vault(&local_vault, merged_records);
                        write_store
                            .import_vault(passphrase.expose_secret(), &merged_vault)
                            .await
                            .map_err(|e| e.to_string())?;

                        Ok(())
                    }
                    SyncCycleResult::Conflicts(_) => {
                        Err("Unexpected unresolved conflicts after resolution choices.".into())
                    }
                    SyncCycleResult::Error(err) => Err(err),
                }
            })
        });

        cx.spawn(async move |app, cx| {
            let res = task.await;
            let _ = app.update(cx, |app, cx| {
                app.drive_sync_in_progress = false;
                if app.current_vault_scope() != sync_scope {
                    tracing::warn!("Discarded stale Google Drive sync completion");
                    if matches!(app.sync_status, AppSyncStatus::Syncing)
                        && !app.is_active_vault_remote()
                    {
                        app.sync_status = AppSyncStatus::Error(
                            "Vault changed during synchronization. Refresh before retrying.".into(),
                        );
                    }
                    cx.notify();
                    return;
                }
                match res {
                    Ok(()) => {
                        let now = std::time::SystemTime::now()
                            .duration_since(std::time::UNIX_EPOCH)
                            .map(|d| d.as_secs())
                            .unwrap_or(0);
                        app.sync_status = AppSyncStatus::UpToDate {
                            last_sync_time: now,
                        };
                        app.start_storage(false, cx);
                    }
                    Err(e) => {
                        tracing::warn!("Google Drive conflict resolution failed");
                        app.sync_status = AppSyncStatus::Error(format!("Resolution error: {e}"));
                    }
                }
                cx.notify();
            });
        })
        .detach();
    }

    pub(crate) fn set_active_vault_drive_opt_in(&mut self, enabled: bool, cx: &mut Context<Self>) {
        if self.desktop.busy || self.is_active_vault_remote() {
            return;
        }
        let Some(path) = self.registry_db_path() else {
            self.desktop.message = Some("Vault registry is unavailable.".into());
            cx.notify();
            return;
        };
        let Some(key) = self.vault_key_for(shellumi_storage::LEGACY_LOCAL_VAULT_ID) else {
            self.desktop.message =
                Some("Unlock the default vault to change Google Drive consent.".into());
            cx.notify();
            return;
        };
        let vault_id = self.active_vault_id.clone();
        let name = self.active_vault.clone();
        let result_vault = vault_id.clone();
        if !enabled {
            self.drive_auto.cancel();
            self.stop_automatic_drive_in_windows(&vault_id, false);
        }
        let active_path = self.active_vault_db_path();
        let active_key = self.active_vault_key();
        self.desktop.busy = true;
        self.desktop.message = None;
        cx.notify();
        let task = cx.background_executor().spawn(async move {
            let runtime = tokio::runtime::Builder::new_current_thread().build().map_err(|e| e.to_string())?;
            runtime.block_on(async {
                if enabled {
                    let active_path = active_path.ok_or("Active vault storage is unavailable.")?;
                    let active_key = active_key.ok_or("Unlock the active vault before enabling sync.")?;
                    let mut active = HostStore::open_existing_with_key(&active_path, Some(&active_key))
                        .await
                        .map_err(|e| e.to_string())?;
                    active.set_vault_id(
                        shellumi_core::VaultId::new(&vault_id).map_err(|e| e.to_string())?,
                    );
                    active.ensure_personal_drive_sync_scope().await.map_err(|e| e.to_string())?;
                }
                let mut registry = HostStore::open_with_key(&path, Some(&key)).await.map_err(|e| e.to_string())?;
                if !registry.set_vault_sync_enabled(&vault_id, enabled).await.map_err(|e| e.to_string())? {
                    return Err("Active vault is missing from the default registry.".to_string());
                }
                tracing::info!(vault_id = %vault_id, enabled, "Saved explicit Google Drive synchronization consent");
                Ok(())
            })
        });
        cx.spawn(async move |app, cx| {
            let result = task.await;
            let _ = app.update(cx, |app, cx| {
                app.desktop.busy = false;
                app.desktop.message = Some(match result {
                    Ok(()) => {
                        if app.active_vault_id == result_vault {
                            app.drive_consent = Some((result_vault, enabled));
                            if !enabled {
                                app.sync_status = AppSyncStatus::LocalOnly;
                            }
                        }
                        format!(
                            "Google Drive synchronization {} for {name}.",
                            if enabled { "enabled" } else { "disabled" }
                        )
                    }
                    Err(error) => {
                        tracing::error!(error = %error, "Could not save Google Drive consent");
                        error
                    }
                });
                cx.notify();
            });
        })
        .detach();
    }

    pub(crate) fn trigger_sync(&mut self, cx: &mut Context<Self>) {
        if self.is_active_vault_remote() {
            self.sync_active_vault(cx);
        } else {
            self.run_drive_sync(false, cx);
        }
    }

    pub(super) fn trigger_automatic_drive_sync(&mut self, cx: &mut Context<Self>) {
        if self.eligible_drive_auto_vault() {
            self.run_drive_sync(true, cx);
        }
    }

    fn run_drive_sync(&mut self, automatic: bool, cx: &mut Context<Self>) {
        if self.drive_sync_in_progress {
            return;
        }
        let Some(path) = self.active_vault_db_path() else {
            self.sync_status = AppSyncStatus::Error("Database not open.".into());
            cx.notify();
            return;
        };

        let registry_id = shellumi_storage::LEGACY_LOCAL_VAULT_ID;
        let (active_key, default_key) = if automatic {
            (
                self.active_vault_keys.get(&self.active_vault_id).cloned(),
                self.active_vault_keys.get(registry_id).cloned(),
            )
        } else {
            (self.active_vault_key(), self.vault_key_for(registry_id))
        };
        let Some(active_key_value) = active_key.as_ref() else {
            self.sync_status = AppSyncStatus::Error("Unlock this vault before syncing it.".into());
            cx.notify();
            return;
        };
        let passphrase = if automatic {
            shellumi_core::SecretString::new(hex::encode(active_key_value.expose_bytes()))
        } else {
            std::env::var("SHELLUMI_VAULT_PASSPHRASE")
                .ok()
                .filter(|value| value.chars().count() >= 8)
                .map(shellumi_core::SecretString::new)
                .unwrap_or_else(|| {
                    shellumi_core::SecretString::new(hex::encode(active_key_value.expose_bytes()))
                })
        };
        let active_vault_id = self.active_vault_id.clone();
        let conflict_vault_id = active_vault_id.clone();
        let Some(registry_path) = self.registry_db_path() else {
            self.sync_status = AppSyncStatus::Error("Vault registry not available.".into());
            cx.notify();
            return;
        };

        let permit = if automatic {
            let Some(database) = self.database.clone() else {
                return;
            };
            let cancel = Arc::new(AtomicBool::new(false));
            {
                let Ok(mut permits) = AUTOMATIC_DRIVE_PERMITS.lock() else {
                    tracing::warn!("Could not register an automatic Drive sync permit");
                    return;
                };
                permits.retain(|(_, _, weak)| weak.strong_count() > 0);
                permits.push((
                    registry_path.clone(),
                    active_vault_id.clone(),
                    Arc::downgrade(&cancel),
                ));
            }
            self.drive_auto.cancellation = Some(cancel.clone());
            Some(AutomaticDrivePermit {
                cancel,
                device_database: database,
                vault: active_vault_id.clone(),
            })
        } else {
            None
        };
        let completion_permit = permit.clone();
        let sync_scope = self.current_vault_scope();
        self.drive_sync_in_progress = true;
        tracing::debug!(automatic, "Starting desktop Google Drive sync");
        self.sync_status = AppSyncStatus::Syncing;
        cx.notify();
        let task = cx.background_executor().spawn(async move {
            let _drive_guard = DRIVE_SYNC_LOCK
                .try_lock()
                .map_err(|_| "Another Google Drive operation is in progress.".to_string())?;
            let check = || -> Result<(), String> {
                if let Some(permit) = &permit {
                    permit.check().map_err(|error| error.to_string())?;
                }
                Ok(())
            };
            check()?;
            let default_key = if automatic && default_key.is_none() {
                let id = shellumi_core::VaultId::new(registry_id).map_err(|e| e.to_string())?;
                let credentials = shellumi_core::default_credential_store();
                shellumi_core::VaultKeyManager::retrieve_key(credentials.as_ref(), &id)
                    .map_err(|_| "Unlock the default vault registry before syncing.".to_owned())?
            } else {
                default_key
            };
            let key = default_key.as_ref().ok_or("Unlock the default vault registry before synchronizing.")?;
            let device_id = match std::env::var("SHELLUMI_DEVICE_ID") {
                Ok(value) if !value.trim().is_empty() && value != "desktop-app" => value,
                _ => crate::data_path::drive_device_id(&crate::data_path::resolve_root_dir(
                    std::path::Path::new(&registry_path),
                ))?,
            };
            let runtime = tokio::runtime::Builder::new_current_thread()
                .build()
                .map_err(|e| e.to_string())?;
            runtime.block_on(async {
                let mut store = HostStore::open_existing_with_key(&path, active_key.as_ref())
                    .await
                    .map_err(|e| e.to_string())?;
                let scoped_id = shellumi_core::VaultId::new(&active_vault_id).map_err(|e| e.to_string())?;
                store.set_vault_id(scoped_id.clone());
                let registry = HostStore::open_existing_with_key(&registry_path, Some(key))
                    .await
                    .map_err(|e| format!("Failed to open vault registry: {e}"))?;
                if !registry
                    .is_vault_sync_enabled(&active_vault_id)
                    .await
                    .map_err(|e| format!("Failed to read vault synchronization setting: {e}"))?
                {
                    tracing::info!(vault_id = %active_vault_id, "Google Drive synchronization is disabled for vault");
                    return Err("Google Drive synchronization is disabled for this vault. Enable it in Settings → Synchronization before syncing.".to_string());
                }
                if !automatic {
                    let directory = registry.build_vault_directory().await.map_err(|e| e.to_string())?;
                    let id = shellumi_core::VaultId::new(registry_id).map_err(|e| e.to_string())?;
                    registry.save_vault_directory_from_model(&id, key, &directory).await.map_err(|e| e.to_string())?;
                }
                if automatic && (registry.is_vault_locked(registry_id).await.map_err(|e| e.to_string())?
                    || registry.is_vault_locked(&active_vault_id).await.map_err(|e| e.to_string())?)
                {
                    return Err("Unlock the vault before syncing.".into());
                }
                check()?;
                let local_vault = export_for_drive(&store, passphrase.expose_secret(), &device_id, active_key.as_ref()).await?;
                check()?;
                let (client, token) = prepare_drive_auth(GuardedDriveTransport {
                    inner: SystemHttpTransport::new(),
                    automatic: permit.clone(),
                })?;
                let client = scope_default_drive_client(
                    client, &crate::data_path::resolve_root_dir(std::path::Path::new(&registry_path)),
                    &local_vault.vault_id,
                )?;
                let cycle_result = if let Some(permit) = &permit {
                    shellumi_core::execute_cloud_vault_sync_checked(
                        &client,
                        token.as_str(),
                        &local_vault,
                        passphrase.expose_secret(),
                        |candidate| {
                            permit.check()?;
                            if candidate.key_envelope != local_vault.key_envelope
                                || candidate.cloud_state.as_ref().map(|state| &state.key)
                                    != local_vault.cloud_state.as_ref().map(|state| &state.key)
                            {
                                return Err(SyncError::Api("Drive contains a different vault unlock revision. Run manual sync to review that change.".into()));
                            }
                            Ok(())
                        },
                    )
                } else {
                    execute_cloud_vault_sync(
                        &client,
                        token.as_str(),
                        &local_vault,
                        passphrase.expose_secret(),
                        None,
                    )
                }.map_err(|e| e.to_string())?;
                check()?;
                if automatic && (!registry.is_vault_sync_enabled(&active_vault_id).await.map_err(|e| e.to_string())?
                    || registry.is_vault_locked(registry_id).await.map_err(|e| e.to_string())?
                    || registry.is_vault_locked(&active_vault_id).await.map_err(|e| e.to_string())?)
                {
                    return Err("The vault was locked or Google Drive sync consent was withdrawn.".into());
                }

                match cycle_result {
                    SyncCycleResult::AlreadySynchronized => Ok((None, !automatic)),
                    SyncCycleResult::Success {
                        merged_records,
                        report,
                    } => {
                        let mut write_store = HostStore::open_existing_with_key(&path, active_key.as_ref())
                            .await
                            .map_err(|e| e.to_string())?;
                        write_store.set_vault_id(scoped_id.clone());
                        let merged_vault = report.synchronized_vault(&local_vault, merged_records);
                        let refresh_inventory = !automatic || report.local_updated > 0
                            || local_vault.encrypted_directory != merged_vault.encrypted_directory;
                        if let Some(permit) = &permit {
                            write_store.apply_automatic_drive_snapshot(
                                passphrase.expose_secret(),
                                &device_id,
                                active_key.as_ref().ok_or("Vault is locked.")?,
                                &local_vault,
                                &merged_vault,
                                || permit.check(),
                            ).await
                        } else {
                            write_store.import_vault(passphrase.expose_secret(), &merged_vault).await
                        }.map_err(|e| e.to_string())?;



                        Ok((None, refresh_inventory))
                    }
                    SyncCycleResult::Conflicts(conflict_views) => Ok((Some(conflict_views), false)),
                    SyncCycleResult::Error(err) => Err(err),
                }
            })
        });

        cx.spawn(async move |app, cx| {
            let res = task.await;
            let _ = app.update(cx, |app, cx| {
                app.drive_sync_in_progress = false;
                app.record_drive_sync_completion();
                if completion_permit
                    .as_ref()
                    .is_some_and(|permit| permit.cancel.load(Ordering::Acquire))
                {
                    if matches!(app.sync_status, AppSyncStatus::Syncing) {
                        app.sync_status = AppSyncStatus::LocalOnly;
                    }
                    tracing::debug!("Discarded cancelled automatic Drive sync completion");
                    cx.notify();
                    return;
                }
                if app.current_vault_scope() != sync_scope {
                    tracing::warn!("Discarded stale Google Drive sync completion");
                    if matches!(app.sync_status, AppSyncStatus::Syncing)
                        && !app.is_active_vault_remote()
                    {
                        app.sync_status = AppSyncStatus::Error(
                            "Vault changed during synchronization. Refresh before retrying.".into(),
                        );
                    }
                    cx.notify();
                    return;
                }
                match res {
                    Ok((Some(conflict_items), _)) => {
                        let total_conflicts = conflict_items.len();
                        let default_resolutions = vec![None; total_conflicts];
                        app.conflict_modal = Some(ConflictModalState {
                            items: conflict_items,
                            selected_index: 0,
                            resolutions: default_resolutions,
                            file_id: "google-drive-sync".into(),
                            vault_id: conflict_vault_id.clone(),
                        });
                        app.sync_status = AppSyncStatus::Conflict {
                            message: format!("{total_conflicts} conflicting changes detected"),
                        };
                    }
                    Ok((None, refresh_inventory)) => {
                        let now = std::time::SystemTime::now()
                            .duration_since(std::time::UNIX_EPOCH)
                            .map(|d| d.as_secs())
                            .unwrap_or(0);
                        app.sync_status = AppSyncStatus::UpToDate {
                            last_sync_time: now,
                        };
                        if refresh_inventory {
                            app.start_storage(false, cx);
                        }
                    }
                    Err(e) => {
                        tracing::warn!("Google Drive synchronization failed");
                        app.sync_status = AppSyncStatus::Error(e);
                    }
                }
                cx.notify();
            });
        })
        .detach();
    }
}
