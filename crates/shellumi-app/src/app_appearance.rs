//! Device-local application color scheme. No vault data or secrets are stored here.
use super::*;
use shellumi_ui::theme::AppScheme;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};

static SAVING: AtomicBool = AtomicBool::new(false);

fn path(database: &str) -> PathBuf {
    Path::new(database).with_extension("appearance")
}

pub(crate) fn load(database: Option<&str>) {
    let Some(database) = database else {
        return;
    };
    match std::fs::read_to_string(path(database)) {
        Ok(value) => {
            if let Some(scheme) = AppScheme::from_id(value.trim()) {
                scheme.set();
            } else {
                tracing::warn!("Invalid saved app color scheme; using Graphite Dark");
            }
        }
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
        Err(error) => tracing::warn!(%error, "Could not load app color scheme"),
    }
}

pub(crate) fn save_bytes(target: &Path, bytes: &[u8]) -> Result<(), String> {
    let parent = target
        .parent()
        .filter(|path| !path.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    std::fs::create_dir_all(parent).map_err(|error| error.to_string())?;
    let mut temporary =
        tempfile::NamedTempFile::new_in(parent).map_err(|error| error.to_string())?;
    temporary
        .write_all(bytes)
        .map_err(|error| error.to_string())?;
    temporary
        .as_file()
        .sync_all()
        .map_err(|error| error.to_string())?;
    temporary
        .persist(target)
        .map_err(|error| error.to_string())?;
    Ok(())
}

fn save(target: &Path, scheme: AppScheme) -> Result<(), String> {
    save_bytes(target, scheme.id().as_bytes())
}

fn device_root(database: &str) -> PathBuf {
    crate::data_path::resolve_root_dir(Path::new(database))
}

fn sidebar_path(database: &str) -> PathBuf {
    device_root(database).join("sidebar-collapsed")
}

pub(crate) fn load_sidebar(database: Option<&str>) -> bool {
    database
        .and_then(|database| std::fs::read_to_string(sidebar_path(database)).ok())
        .is_some_and(|value| value.trim() == "true")
}

pub(crate) fn save_sidebar(database: &str, collapsed: bool) -> Result<(), String> {
    save_bytes(
        &sidebar_path(database),
        if collapsed { b"true" } else { b"false" },
    )
}

/// Stable device-local inventory keys. SFTP and transfers deliberately have no key.
#[derive(Clone, Copy, Debug)]
pub(crate) enum InventorySection {
    Hosts,
    Keychain,
    KnownHosts,
    Snippets,
    Workspaces,
    Tunnels,
    Recordings,
}

impl InventorySection {
    fn file_name(self) -> &'static str {
        match self {
            Self::Hosts => "hosts",
            Self::Keychain => "keychain",
            Self::KnownHosts => "known-hosts",
            Self::Snippets => "snippets",
            Self::Workspaces => "workspaces",
            Self::Tunnels => "port-forwarding",
            Self::Recordings => "session-logs",
        }
    }
}

fn inventory_view_path(database: &str, section: InventorySection) -> PathBuf {
    device_root(database)
        .join("inventory-views")
        .join(section.file_name())
}

pub(crate) fn load_inventory_list(database: Option<&str>, section: InventorySection) -> bool {
    let Some(database) = database else {
        return false;
    };
    match std::fs::read_to_string(inventory_view_path(database, section)) {
        Ok(value) => match value.trim() {
            "list" => true,
            "grid" => false,
            _ => {
                tracing::warn!(?section, "Invalid inventory view preference");
                false
            }
        },
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => false,
        Err(error) => {
            tracing::warn!(%error, ?section, "Could not load inventory view preference");
            false
        }
    }
}

fn save_inventory_list(
    database: &str,
    section: InventorySection,
    list: bool,
) -> Result<(), String> {
    save_bytes(
        &inventory_view_path(database, section),
        if list { b"list" } else { b"grid" },
    )
}

impl Shellumi {
    /// Apply immediately and persist only this section, avoiding cross-window
    /// overwrites of unrelated inventory preferences or general settings.
    pub(crate) fn set_inventory_list(
        &mut self,
        section: InventorySection,
        list: bool,
        cx: &mut Context<Self>,
    ) {
        match section {
            InventorySection::Hosts => {
                self.view_mode = if list {
                    HostViewMode::List
                } else {
                    HostViewMode::Grid
                };
            }
            InventorySection::Keychain => self.desktop.keychain_list = list,
            InventorySection::KnownHosts => self.desktop.known_hosts_list = list,
            InventorySection::Snippets => self.desktop.snippets_list = list,
            InventorySection::Workspaces => self.desktop.workspaces_list = list,
            InventorySection::Tunnels => self.desktop.tunnels_list = list,
            InventorySection::Recordings => self.desktop.recordings_list = list,
        }
        // Tiny atomic write on explicit user input, using the same durable
        // device-local save primitive as sidebar preferences.
        if let Some(database) = self.database.as_deref() {
            if let Err(error) = save_inventory_list(database, section, list) {
                tracing::warn!(%error, ?section, "Could not save inventory view preference");
                self.desktop.message = Some("Could not remember inventory view choice.".into());
            }
        } else {
            self.desktop.message = Some("Device settings storage is unavailable.".into());
        }
        cx.notify();
    }
}

type Preferences = shellumi_storage::desktop::Preferences;

fn preferences_path(database: &str) -> PathBuf {
    device_root(database).join("application-preferences.json")
}

pub(crate) fn load_device_preferences(database: &str) -> Result<Preferences, String> {
    let target = preferences_path(database);
    let mut prefs = match std::fs::read(target) {
        Ok(bytes) => serde_json::from_slice::<Preferences>(&bytes).map_err(|e| e.to_string())?,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            // Deterministic migration from the default vault, never the selected vault.
            let mut legacy = Preferences::load(&crate::data_path::resolve_vault_db_file(
                Path::new(database),
                "legacy-local",
            ))?;
            legacy.drive_auto_sync_minutes.clear();
            legacy
        }
        Err(e) => return Err(e.to_string()),
    };
    // Vault-specific security policies are never promoted to global defaults.
    prefs.record_input_enabled = false;
    prefs.osc52_policy = "deny".into();
    prefs.validate()?;
    Ok(prefs)
}

static DEVICE_PREFERENCES_WRITE: std::sync::Mutex<()> = std::sync::Mutex::new(());

pub(crate) fn save_device_preferences(database: &str, prefs: &Preferences) -> Result<(), String> {
    let _guard = DEVICE_PREFERENCES_WRITE
        .lock()
        .map_err(|_| "Device preferences write lock is unavailable.")?;
    let mut prefs = prefs.clone();
    // An unrelated Settings edit from another window must not restore stale
    // permission for unattended writes.
    prefs.drive_auto_sync_minutes = load_device_preferences(database)
        .unwrap_or_else(|_| {
            tracing::warn!("Ignoring unreadable automatic Drive preferences during Settings save");
            Preferences::default()
        })
        .drive_auto_sync_minutes;
    write_device_preferences(database, prefs)
}

pub(crate) fn save_drive_auto_preference(
    database: &str,
    vault: String,
    minutes: Option<u16>,
) -> Result<std::collections::BTreeMap<String, u16>, String> {
    let _guard = DEVICE_PREFERENCES_WRITE
        .lock()
        .map_err(|_| "Device preferences write lock is unavailable.")?;
    let mut prefs = load_device_preferences(database)?;
    match minutes {
        Some(minutes)
            if shellumi_storage::desktop::DRIVE_AUTO_SYNC_INTERVALS.contains(&minutes) =>
        {
            prefs.drive_auto_sync_minutes.insert(vault, minutes);
        }
        Some(_) => return Err("Unsupported Google Drive interval.".into()),
        None => {
            prefs.drive_auto_sync_minutes.remove(&vault);
        }
    }
    let saved = prefs.drive_auto_sync_minutes.clone();
    write_device_preferences(database, prefs)?;
    Ok(saved)
}

fn write_device_preferences(database: &str, mut prefs: Preferences) -> Result<(), String> {
    prefs.record_input_enabled = false;
    prefs.osc52_policy = "deny".into();
    prefs.validate()?;
    let bytes = serde_json::to_vec_pretty(&prefs).map_err(|e| e.to_string())?;
    save_bytes(&preferences_path(database), &bytes)
}

/// Changes selected by the user in onboarding. Untouched values are never
/// rewritten on a rerun; the current device preferences are merged at save time.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) struct SetupAppearanceChanges {
    pub scheme: Option<AppScheme>,
    pub terminal: Option<shellumi_storage::desktop::TerminalTheme>,
    pub legacy_ssh: Option<bool>,
    pub terminal_resources: Option<bool>,
    pub host_reachability: Option<bool>,
    pub host_logo_detection: Option<bool>,
}

pub(crate) fn save_setup_appearance(
    database: &Path,
    changes: SetupAppearanceChanges,
) -> Result<(), String> {
    if changes == SetupAppearanceChanges::default() {
        return Ok(());
    }
    let database = database
        .to_str()
        .ok_or("The device preferences path is not valid UTF-8.")?;
    if changes.terminal.is_some()
        || changes.legacy_ssh.is_some()
        || changes.terminal_resources.is_some()
        || changes.host_reachability.is_some()
        || changes.host_logo_detection.is_some()
    {
        let mut prefs = load_device_preferences(database)?;
        if let Some(terminal) = changes.terminal {
            prefs.terminal_theme = terminal;
        }
        if let Some(legacy) = changes.legacy_ssh {
            prefs.allow_legacy_ssh_algorithms = legacy;
        }
        if let Some(enabled) = changes.terminal_resources {
            prefs.terminal_resources_enabled = enabled;
        }
        if let Some(enabled) = changes.host_reachability {
            prefs.host_reachability_enabled = enabled;
        }
        if let Some(enabled) = changes.host_logo_detection {
            prefs.host_logo_detection_enabled = enabled;
        }
        // The SSHv1/Plink setting and all other device preferences are untouched.
        save_device_preferences(database, &prefs)?;
    }
    if let Some(scheme) = changes.scheme {
        save(&path(database), scheme)?;
    }
    tracing::info!(
        application_theme_changed = changes.scheme.is_some(),
        terminal_theme_changed = changes.terminal.is_some(),
        legacy_ssh_changed = changes.legacy_ssh.is_some(),
        terminal_resources_changed = changes.terminal_resources.is_some(),
        host_reachability_changed = changes.host_reachability.is_some(),
        host_logo_detection_changed = changes.host_logo_detection.is_some(),
        "Saved onboarding device preferences"
    );
    Ok(())
}

pub(crate) fn merge_vault_policy(device: &mut Preferences, vault: &Preferences) {
    device.record_input_enabled = vault.record_input_enabled;
    device.osc52_policy.clone_from(&vault.osc52_policy);
}

impl Shellumi {
    pub(crate) fn set_app_scheme(&mut self, scheme: AppScheme, cx: &mut Context<Self>) {
        self.desktop.settings_scheme_menu = false;
        let Some(database) = self.database.as_deref() else {
            self.desktop.message = Some("Device settings storage is unavailable.".into());
            cx.notify();
            return;
        };
        if SAVING.swap(true, Ordering::AcqRel) {
            self.desktop.message = Some("Another appearance change is being saved.".into());
            cx.notify();
            return;
        }
        let target = path(database);
        let task = cx
            .background_executor()
            .spawn(async move { save(&target, scheme) });
        cx.spawn(async move |app, cx| {
            let result = task.await;
            SAVING.store(false, Ordering::Release);
            if result.is_ok() {
                scheme.set();
            }
            let _ = app.update(cx, |app, cx| {
                app.desktop.message = Some(match result {
                    Ok(()) => {
                        tracing::info!(scheme = scheme.id(), "Saved device color scheme");
                        cx.refresh_windows();
                        "Application color scheme saved.".into()
                    }
                    Err(error) => {
                        tracing::warn!(%error, "Could not save app color scheme");
                        "Could not save the application color scheme.".into()
                    }
                });
                cx.notify();
            });
        })
        .detach();
        cx.notify();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn setup_appearance_merges_only_explicitly_changed_device_settings() {
        use shellumi_storage::desktop::TerminalTheme;
        let dir = tempfile::tempdir().unwrap();
        let database = dir.path().join("vaults/default.db");
        let base = database.to_str().unwrap();
        let current = Preferences {
            allow_ssh_v1: true,
            terminal_font_size: 19,
            host_reachability_seconds: 75,
            ..Preferences::default()
        };
        save_device_preferences(base, &current).unwrap();
        save_setup_appearance(&database, SetupAppearanceChanges::default()).unwrap();
        assert_eq!(load_device_preferences(base).unwrap(), current);
        assert!(!path(base).exists());
        save_setup_appearance(
            &database,
            SetupAppearanceChanges {
                scheme: Some(AppScheme::Midnight),
                terminal: Some(TerminalTheme::Nord),
                legacy_ssh: Some(true),
                terminal_resources: Some(true),
                host_reachability: Some(true),
                host_logo_detection: Some(true),
            },
        )
        .unwrap();
        let saved = load_device_preferences(base).unwrap();
        assert_eq!(saved.terminal_theme, TerminalTheme::Nord);
        assert!(saved.allow_legacy_ssh_algorithms);
        assert!(saved.allow_ssh_v1);
        assert!(saved.terminal_resources_enabled);
        assert!(saved.host_reachability_enabled);
        assert!(saved.host_logo_detection_enabled);
        assert_eq!(saved.host_reachability_seconds, 75);
        assert_eq!(saved.terminal_font_size, 19);
        assert_eq!(std::fs::read_to_string(path(base)).unwrap(), "midnight");
        save_setup_appearance(
            &database,
            SetupAppearanceChanges {
                legacy_ssh: Some(false),
                ..Default::default()
            },
        )
        .unwrap();
        assert!(
            !load_device_preferences(base)
                .unwrap()
                .allow_legacy_ssh_algorithms
        );
    }

    #[test]
    fn stale_window_preferences_cannot_reenable_automatic_drive() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("vaults/default.db");
        let root = path.to_str().unwrap();
        save_drive_auto_preference(root, "personal".into(), Some(15)).unwrap();
        save_drive_auto_preference(root, "work".into(), Some(60)).unwrap();
        let stale = load_device_preferences(root).unwrap();
        assert_eq!(stale.drive_auto_sync_interval("personal"), Some(15));
        save_drive_auto_preference(root, "personal".into(), None).unwrap();
        save_device_preferences(root, &stale).unwrap();
        let actual = load_device_preferences(root).unwrap();
        assert_eq!(actual.drive_auto_sync_interval("personal"), None);
        assert_eq!(actual.drive_auto_sync_interval("work"), Some(60));
    }

    #[test]
    fn application_preferences_and_sidebar_are_independent_of_vault() {
        let dir = tempfile::tempdir().unwrap();
        let first = dir.path().join("vaults/default.db");
        let second = dir.path().join("vaults/second.db");
        let first = first.to_str().unwrap();
        let second = second.to_str().unwrap();
        let mut prefs = Preferences {
            startup_overview: false,
            record_input_enabled: true,
            osc52_policy: "allow_write".into(),
            ..Preferences::default()
        };
        save_device_preferences(first, &prefs).unwrap();
        save_sidebar(first, true).unwrap();
        let loaded = load_device_preferences(second).unwrap();
        assert!(!loaded.startup_overview);
        assert!(!loaded.record_input_enabled);
        assert_eq!(loaded.osc52_policy, "deny");
        assert!(load_sidebar(Some(second)));
        merge_vault_policy(&mut prefs, &loaded);
        assert!(!prefs.record_input_enabled);
        assert_eq!(prefs.osc52_policy, "deny");
    }

    #[test]
    fn inventory_views_are_independent_device_preferences() {
        use InventorySection::*;
        let dir = tempfile::tempdir().unwrap();
        let first = dir.path().join("vaults/default.db");
        let second = dir.path().join("vaults/second.db");
        let first = first.to_str().unwrap();
        let second = second.to_str().unwrap();
        let sections = [
            Hosts, Keychain, KnownHosts, Snippets, Workspaces, Tunnels, Recordings,
        ];

        for section in sections {
            assert!(!load_inventory_list(Some(first), section));
            save_inventory_list(first, section, true).unwrap();
            assert!(load_inventory_list(Some(second), section));
        }
        save_inventory_list(second, Snippets, false).unwrap();
        assert!(!load_inventory_list(Some(first), Snippets));
        assert!(load_inventory_list(Some(first), Hosts));
        assert!(load_inventory_list(Some(first), Keychain));
        assert!(load_inventory_list(Some(first), KnownHosts));
        assert!(load_inventory_list(Some(first), Workspaces));
        assert!(load_inventory_list(Some(first), Tunnels));
        assert!(load_inventory_list(Some(first), Recordings));
        assert!(!load_inventory_list(None, Hosts));

        std::fs::write(inventory_view_path(first, Hosts), "invalid").unwrap();
        assert!(!load_inventory_list(Some(second), Hosts));
        assert!(load_inventory_list(Some(second), Tunnels));
    }

    #[test]
    fn device_scheme_round_trips_and_replaces_previous_value() {
        let dir = tempfile::tempdir().expect("temp directory");
        let target = dir.path().join("appearance");
        for scheme in AppScheme::ALL {
            save(&target, scheme).expect("save scheme");
            let raw = std::fs::read_to_string(&target).expect("read scheme");
            assert_eq!(AppScheme::from_id(&raw), Some(scheme));
        }
        assert_eq!(AppScheme::from_id("invalid"), None);
    }
}
