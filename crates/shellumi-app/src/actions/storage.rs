//! Storage actions.
use super::*;

#[derive(Debug)]
enum StartupStorageError {
    VaultUpgrade(String),
    Other(String),
}

impl From<String> for StartupStorageError {
    fn from(error: String) -> Self {
        Self::Other(error)
    }
}

impl StartupStorageError {
    fn database(error: shellumi_storage::StorageError) -> Self {
        if error.is_schema_upgrade_error() {
            Self::VaultUpgrade(error.to_string())
        } else {
            Self::Other(error.to_string())
        }
    }

    fn into_message(self) -> (String, bool) {
        match self {
            Self::VaultUpgrade(message) => (message, true),
            Self::Other(message) => (message, false),
        }
    }
}

impl Shellumi {
    /// Returns the database path for the vault registry (always default.db).
    pub(crate) fn registry_db_path(&self) -> Option<String> {
        let base = self.database.as_deref()?;
        let path = data_path::resolve_vault_db_file(
            std::path::Path::new(base),
            shellumi_storage::LEGACY_LOCAL_VAULT_ID,
        );
        path.to_str().map(str::to_owned)
    }

    /// Returns the database path for the active vault.
    pub(crate) fn active_vault_db_path(&self) -> Option<String> {
        let base = self.database.as_deref()?;
        let path =
            data_path::resolve_vault_db_file(std::path::Path::new(base), &self.active_vault_id);
        path.to_str().map(str::to_owned)
    }

    /// Returns the database path for a given vault ID.
    #[allow(dead_code)]
    pub(crate) fn vault_db_path(&self, vault_id: &str) -> Option<String> {
        let base = self.database.as_deref()?;
        let path = data_path::resolve_vault_db_file(std::path::Path::new(base), vault_id);
        path.to_str().map(str::to_owned)
    }

    /// Returns the active vault's DEK from memory or the OS Keychain.
    pub(crate) fn active_vault_key(&self) -> Option<shellumi_core::VaultKey> {
        self.vault_key_for(&self.active_vault_id)
    }

    /// Returns the DEK for the specified vault from memory or OS credential storage.
    pub(crate) fn vault_key_for(&self, vault_id: &str) -> Option<shellumi_core::VaultKey> {
        if let Some(key) = self.active_vault_keys.get(vault_id) {
            return Some(key.clone());
        }
        if let Ok(vid) = shellumi_core::VaultId::new(vault_id) {
            let cred_store = shellumi_core::default_credential_store();
            shellumi_core::VaultKeyManager::retrieve_key(&*cred_store, &vid)
                .ok()
                .flatten()
        } else {
            None
        }
    }

    pub(crate) fn start_storage(&mut self, create_parent: bool, cx: &mut Context<Self>) {
        self.vault_load_generation = self.vault_load_generation.wrapping_add(1);
        self.connection_ops.cancel_for_vault();
        self.enforce_sftp_vault_scope(true);
        let gen = self.vault_load_generation;
        let Some(path) = self.active_vault_db_path() else {
            if let Some(tx) = self.startup_ready_tx.take() {
                let _ = tx.try_send(Err("No active vault database path configured".into()));
            }
            return;
        };
        let Some(base_db) = self.database.clone() else {
            if let Some(tx) = self.startup_ready_tx.take() {
                let _ = tx.try_send(Err("No base database path configured".into()));
            }
            return;
        };
        let active_vault_id = self.active_vault_id.clone();
        let active_vault_id_task = active_vault_id.clone();
        let in_memory_key = self.active_vault_key();
        let registry_path = self.registry_db_path();
        let registry_key = if registry_path.as_deref() == Some(path.as_str()) {
            in_memory_key.clone()
        } else {
            self.vault_key_for(shellumi_storage::LEGACY_LOCAL_VAULT_ID)
        };
        self.hosts = HostState::Loading;
        self.desktop.key_review = Default::default();
        cx.notify();
        let task = cx.background_executor().spawn(async move {
            let base_path = std::path::Path::new(&base_db);
            let base_dir = if base_path.is_dir() {
                base_path
            } else if let Some(parent) = base_path.parent() {
                if parent.file_name() == Some(std::ffi::OsStr::new("vaults")) {
                    parent.parent().unwrap_or(parent)
                } else {
                    parent
                }
            } else {
                std::path::Path::new(".")
            };

            // Legacy migration must run in the isolated migration worker via Setup Wizard,
            // never in-process during normal storage initialization.
            let cred_store = shellumi_core::default_credential_store();
            if shellumi_storage::MigrationEngine::is_migration_needed(base_dir) {
                let (inventory, resolution) =
                    crate::actions::setup_wizard_controller::inspect_onboarding(base_dir, false);
                if !inventory.retains_legacy_source()
                    || !matches!(
                        resolution.route,
                        shellumi_core::onboarding::OnboardingRoute::ExistingVault
                    )
                {
                    return Err(
                        "MigrationRequired: Legacy data detected. Complete migration in the Setup Wizard before opening storage.".to_string().into(),
                    );
                }
            }

            if create_parent {
                data_path::prepare_parent(std::path::Path::new(&path))?;
            }
            let key = match in_memory_key {
                Some(k) => Some(k),
                None => {
                    if let Ok(vid) = shellumi_core::VaultId::new(&active_vault_id_task) {
                        shellumi_core::VaultKeyManager::retrieve_key(&*cred_store, &vid)
                            .ok()
                            .flatten()
                    } else {
                        None
                    }
                }
            };
            let runtime = tokio::runtime::Builder::new_current_thread()
                .build()
                .map_err(|error| error.to_string())?;
            runtime.block_on(async {
                let mut store = HostStore::open_with_key(&path, key.as_ref())
                    .await
                    .map_err(StartupStorageError::database)?;
                if let Ok(vid) = shellumi_core::VaultId::new(&active_vault_id_task) {
                    store.set_vault_id(vid);
                }
                let hosts = store.list().await.map_err(|error| error.to_string())?;
                let snippets = store
                    .list_snippets()
                    .await
                    .map_err(|error| error.to_string())?;
                let snippet_packages = store.list_snippet_packages().await.map_err(|error| error.to_string())?;
                let workspaces = store
                    .list_workspaces()
                    .await
                    .map_err(|error| error.to_string())?;
                let identities = store
                    .list_identities()
                    .await
                    .map_err(|error| error.to_string())?;
                let tunnels = store.list_tunnels().await;
                let cloud_providers = store.list_cloud_providers().await.unwrap_or_default();
                let groups = store.list_groups().await.map_err(|e| e.to_string());
                let preferences = crate::app_appearance::load_device_preferences(&base_db)
                    .and_then(|mut device| {
                        let vault = shellumi_storage::desktop::Preferences::load(
                            std::path::Path::new(&path),
                        )?;
                        crate::app_appearance::merge_vault_policy(&mut device, &vault);
                        Ok(device)
                    });
                let team = async {
                    let members = store.list_team_members(&active_vault_id_task).await?;
                    let devices = store
                        .list_enrolled_devices_for_vault(&active_vault_id_task)
                        .await?;
                    let incomplete = store
                        .list_incomplete_enrollment_operations(&active_vault_id_task)
                        .await?;
                    Ok::<_, shellumi_storage::StorageError>((members, devices, incomplete))
                }
                .await;
                // Personal is both the active vault and the registry. Reuse the
                // already-open store instead of opening the same encrypted file.
                let mut replacement_pending = false;
                if registry_path.as_deref() == Some(path.as_str()) {
                    match store.has_pending_device_replacements(&active_vault_id_task).await {
                        Ok(pending) => replacement_pending = pending,
                        Err(error) => tracing::warn!(%error, "Unable to read device replacement journal"),
                    }
                }
                drop(store);
                // For another vault, read registry metadata only after releasing
                // the active database. Registry access may legitimately be locked.
                if let Some(registry_path) = registry_path.filter(|p| p != &path) {
                    match HostStore::open_with_key(&registry_path, registry_key.as_ref()).await {
                        Ok(registry) => {
                            match registry.has_pending_device_replacements(&active_vault_id_task).await {
                                Ok(pending) => replacement_pending = pending,
                                Err(error) => tracing::warn!(%error, "Unable to read device replacement journal"),
                            }
                        }
                        Err(error) => tracing::warn!(%error, "Unable to open device replacement journal"),
                    }
                }
                Ok::<_, StartupStorageError>((
                    hosts, snippets, snippet_packages, workspaces, identities, tunnels, cloud_providers,
                    groups, preferences, team, replacement_pending, key,
                ))
            })
        });
        cx.spawn(async move |app, cx| {
            let result = task.await;
            let _ = app.update(cx, |app, cx| {
                if app.active_vault_id != active_vault_id || app.vault_load_generation != gen {
                    tracing::warn!(
                        task_vault = %active_vault_id,
                        current_vault = %app.active_vault_id,
                        task_gen = gen,
                        current_gen = app.vault_load_generation,
                        "Discarded stale start_storage result from previous vault or operation"
                    );
                    if let Some(tx) = app.startup_ready_tx.take() {
                        let _ = tx.try_send(Err("Discarded stale start_storage result".into()));
                    }
                    return;
                }
                match result {
                    Ok((
                        hosts,
                        snippets,
                        snippet_packages,
                        workspaces,
                        identities,
                        tunnels,
                        cloud_providers,
                        groups,
                        preferences,
                        team,
                        replacement_pending,
                        key,
                    )) => {
                        if let Some(k) = key {
                            app.active_vault_keys.insert(active_vault_id.clone(), k);
                        }
                        app.hosts = HostState::Loaded(hosts);
                        app.enforce_sftp_vault_scope(false);
                        app.snippets = snippets;
                        app.snippet_package_specs = snippet_packages;
                        app.workspaces = workspaces;
                        app.identities = identities;
                        app.scan_local_keys(cx);
                        match tunnels {
                            Ok(tunnels) => {
                                // Sync, host deletion or another window may remove
                                // or replace a profile without using this inspector.
                                for previous in &app.tunnels {
                                    if !tunnels.iter().any(|next| next.id == previous.id
                                        && next.host_id == previous.host_id && next.rule == previous.rule)
                                    {
                                        app.connection_ops.cancel_tunnel(&active_vault_id, previous.id);
                                        app.tunnel_runtime.stop(&active_vault_id, previous.id);
                                    }
                                }
                                app.tunnels = tunnels;
                            }
                            Err(error) => {
                                tracing::warn!(%error, "Could not refresh saved SSH tunnels");
                            }
                        }
                        app.cloud_providers = cloud_providers;
                        match groups {
                            Ok(groups) => app.desktop.groups = groups,
                            Err(error) => {
                                app.desktop.groups.clear();
                                tracing::warn!(%error, "Unable to load vault groups");
                                app.desktop.message = Some(error);
                            }
                        }
                        match preferences {
                            Ok(preferences) => {
                                app.desktop.preferences = preferences;
                                app.apply_loaded_preferences(false);
                            }
                            Err(error) => {
                                tracing::warn!(%error, "Unable to load vault preferences");
                                app.desktop.preferences = shellumi_storage::desktop::Preferences::default();
                                app.apply_loaded_preferences(false);
                                app.desktop.message = Some(error);
                            }
                        }
                        if !app.startup_view_resolved {
                            app.startup_view_resolved = true;
                            app.check_application_update_at_startup(cx);
                            if app.page.is_none() && app.tabs.is_empty() {
                                app.page = app.desktop.preferences.startup_overview.then_some("Overview");
                            }
                            app.maybe_show_whats_new_at_startup(cx);
                        }
                        let mut recover_enrollment = replacement_pending;
                        match team {
                            Ok((members, devices, incomplete)) => {
                                app.team_members = members;
                                app.enrolled_devices = devices;
                                recover_enrollment |= incomplete.iter().any(
                                    shellumi_storage::EnrollmentOperationRecord::can_attempt_reconciliation,
                                );
                                app.incomplete_enrollments = incomplete;
                            }
                            Err(error) => {
                                tracing::warn!(%error, "Unable to load vault team state");
                                app.team_members.clear();
                                app.enrolled_devices.clear();
                                app.incomplete_enrollments.clear();
                            }
                        }
                        app.has_pending_device_replacements = replacement_pending;
                        tracing::debug!(vault_id = %active_vault_id, "Initial vault snapshot loaded; refreshing registry");
                        app.load_vault_list(cx);
                        if recover_enrollment {
                            app.resume_incomplete_enrollments(cx);
                        }
                        if let Some(tx) = app.startup_ready_tx.take() {
                            tracing::info!(vault_id = %active_vault_id, "Startup storage initialized successfully");
                            let _ = tx.try_send(Ok(()));
                        }
                    }
                    Err(error) => {
                        let (error, vault_upgrade) = error.into_message();
                        if let Some(tx) = app.startup_ready_tx.take() {
                            tracing::error!(vault_id = %active_vault_id, error = %error, "Startup storage initialization failed");
                            let _ = tx.try_send(Err(error.clone()));
                        }
                        if error.starts_with("MigrationRequired:") {
                            app.hosts = HostState::MigrationRequired(error.clone());
                        } else {
                            app.hosts = HostState::Error(error.clone());
                            if !vault_upgrade
                                && (error.contains("encryption")
                                    || error.contains("key")
                                    || error.contains("locked"))
                            {
                                let vid = app.active_vault_id.clone();
                                let vname = app.active_vault.clone();
                                app.open_unlock_vault_modal(vid, vname, cx);
                            }
                        }
                    }
                }
                cx.notify();
            });
        })
        .detach();
    }

    pub(crate) fn load_identities(&mut self, cx: &mut Context<Self>) {
        let Some(path) = self.active_vault_db_path() else {
            return;
        };
        let active_vault_id = self.active_vault_id.clone();
        let active_vault_id_task = active_vault_id.clone();
        let gen = self.vault_load_generation;
        let in_memory_key = self.active_vault_key();
        let task = cx.background_executor().spawn(async move {
            let key = match in_memory_key {
                Some(k) => Some(k),
                None => {
                    if let Ok(vid) = shellumi_core::VaultId::new(&active_vault_id_task) {
                        let cred_store = shellumi_core::default_credential_store();
                        shellumi_core::VaultKeyManager::retrieve_key(&*cred_store, &vid)
                            .ok()
                            .flatten()
                    } else {
                        None
                    }
                }
            };
            let runtime = tokio::runtime::Builder::new_current_thread()
                .build()
                .map_err(|e| e.to_string())?;
            runtime.block_on(async {
                let mut store = HostStore::open_with_key(&path, key.as_ref())
                    .await
                    .map_err(|e| e.to_string())?;
                if let Ok(vid) = shellumi_core::VaultId::new(&active_vault_id_task) {
                    store.set_vault_id(vid);
                }
                store.list_identities().await.map_err(|e| e.to_string())
            })
        });
        cx.spawn(async move |app, cx| {
            let res = task.await;
            let _ = app.update(cx, |app, cx| {
                if app.active_vault_id == active_vault_id && app.vault_load_generation == gen {
                    if let Ok(ids) = res {
                        app.identities = ids;
                        if app.page == Some("Keychain") {
                            app.scan_local_keys(cx);
                        }
                        cx.notify();
                    }
                }
            });
        })
        .detach();
    }

    pub(crate) fn load_cloud_providers(&mut self, cx: &mut Context<Self>) {
        let Some(path) = self.active_vault_db_path() else {
            return;
        };
        let active_vault_id = self.active_vault_id.clone();
        let gen = self.vault_load_generation;
        let in_memory_key = self.active_vault_key();
        let task = cx.background_executor().spawn(async move {
            let runtime = tokio::runtime::Builder::new_current_thread()
                .build()
                .map_err(|e| e.to_string())?;
            runtime.block_on(async {
                let store = HostStore::open_with_key(&path, in_memory_key.as_ref())
                    .await
                    .map_err(|e| e.to_string())?;
                store
                    .list_cloud_providers()
                    .await
                    .map_err(|e| e.to_string())
            })
        });
        cx.spawn(async move |app, cx| {
            let res = task.await;
            let _ = app.update(cx, |app, cx| {
                if app.active_vault_id == active_vault_id && app.vault_load_generation == gen {
                    if let Ok(providers) = res {
                        app.cloud_providers = providers;
                        cx.notify();
                    }
                }
            });
        })
        .detach();
    }

    pub(crate) fn load_team_members(&mut self, cx: &mut Context<Self>) {
        let Some(path) = self.active_vault_db_path() else {
            return;
        };
        let active_vault_id = self.active_vault_id.clone();
        let active_vault_id_task = active_vault_id.clone();
        let gen = self.vault_load_generation;
        let in_memory_key = self.active_vault_key();
        let registry_path = self.registry_db_path();
        let registry_key = self.vault_key_for(shellumi_storage::LEGACY_LOCAL_VAULT_ID);
        let task = cx.background_executor().spawn(async move {
            let runtime = tokio::runtime::Builder::new_current_thread()
                .build()
                .map_err(|e| e.to_string())?;
            runtime.block_on(async {
                let store = HostStore::open_with_key(&path, in_memory_key.as_ref())
                    .await
                    .map_err(|e| e.to_string())?;
                let members = store
                    .list_team_members(&active_vault_id_task)
                    .await
                    .map_err(|e| e.to_string())?;
                let devices = store
                    .list_enrolled_devices_for_vault(&active_vault_id_task)
                    .await
                    .map_err(|e| e.to_string())?;
                let incomplete = store
                    .list_incomplete_enrollment_operations(&active_vault_id_task)
                    .await
                    .map_err(|e| e.to_string())?;
                let mut replacement_pending = false;
                if registry_path.as_deref() == Some(path.as_str()) {
                    match store.has_pending_device_replacements(&active_vault_id_task).await {
                        Ok(pending) => replacement_pending = pending,
                        Err(error) => tracing::warn!(%error, "Unable to read device replacement journal"),
                    }
                }
                drop(store);
                if let Some(registry_path) = registry_path.filter(|p| p != &path) {
                    match HostStore::open_with_key(&registry_path, registry_key.as_ref()).await {
                        Ok(registry) => {
                            match registry.has_pending_device_replacements(&active_vault_id_task).await {
                                Ok(pending) => replacement_pending = pending,
                                Err(error) => tracing::warn!(%error, "Unable to read device replacement journal"),
                            }
                        }
                        Err(error) => tracing::warn!(%error, "Unable to open device replacement journal"),
                    }
                }
                Ok::<_, String>((members, devices, incomplete, replacement_pending))
            })
        });
        cx.spawn(async move |app, cx| {
            let res = task.await;
            let _ = app.update(cx, |app, cx| {
                if app.active_vault_id == active_vault_id && app.vault_load_generation == gen {
                    if let Ok((members, devices, incomplete, replacement_pending)) = res {
                        app.team_members = members;
                        app.enrolled_devices = devices;
                        let has_recoverable_enrollment = incomplete.iter().any(
                            shellumi_storage::EnrollmentOperationRecord::can_attempt_reconciliation,
                        );
                        app.incomplete_enrollments = incomplete;
                        app.has_pending_device_replacements = replacement_pending;
                        if has_recoverable_enrollment || replacement_pending {
                            app.resume_incomplete_enrollments(cx);
                        }
                        cx.notify();
                    }
                }
            });
        })
        .detach();
    }
}
