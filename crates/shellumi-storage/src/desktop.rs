//! Local desktop operations. Call from a background worker, never the UI thread.
use crate::{HostStore, SavedSnippet, SavedWorkspace};
use serde::{Deserialize, Serialize};
use shellumi_core::snippet::SnippetPackageRecord;
use shellumi_core::{Snippet, WorkspaceSession};
use std::path::{Path, PathBuf};

/// Independent terminal color schemes.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TerminalTheme {
    #[default]
    Shellumi,
    Dracula,
    Nord,
    SolarizedDark,
    SolarizedLight,
}

impl TerminalTheme {
    pub const ALL: [Self; 5] = [
        Self::Shellumi,
        Self::Dracula,
        Self::Nord,
        Self::SolarizedDark,
        Self::SolarizedLight,
    ];

    pub fn label(self) -> &'static str {
        match self {
            Self::Shellumi => "Shellumi Dark",
            Self::Dracula => "Dracula",
            Self::Nord => "Nord",
            Self::SolarizedDark => "Solarized Dark",
            Self::SolarizedLight => "Solarized Light",
        }
    }
}

/// Terminal families have stable serialized identifiers, not platform-dependent names.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TerminalFont {
    #[default]
    JetBrainsMono,
    FiraCode,
    Hack,
    System,
}

impl TerminalFont {
    pub const ALL: [Self; 4] = [
        Self::JetBrainsMono,
        Self::FiraCode,
        Self::Hack,
        Self::System,
    ];

    pub fn label(self) -> &'static str {
        match self {
            Self::JetBrainsMono => "JetBrainsMono Nerd Font Mono",
            Self::FiraCode => "FiraCode Nerd Font Mono",
            Self::Hack => "Hack Nerd Font Mono",
            Self::System => "System monospace",
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct Preferences {
    pub terminal_theme: TerminalTheme,
    pub local_shell: String,
    pub terminal_font_size: u16,
    pub terminal_font: TerminalFont,
    pub terminal_line_height_percent: u16,
    pub scrollback_lines: usize,
    pub ui_font_size: u16,
    pub animations_enabled: bool,
    pub show_hidden_files: bool,
    pub startup_overview: bool,
    pub update_channel: shellumi_core::update::UpdateChannel,
    pub automatic_update_check: bool,
    pub bell_mode: String,
    pub bell_volume: u8,
    pub copy_on_select: bool,
    pub record_input_enabled: bool,
    pub osc52_policy: String,
    pub cursor_shape: String,
    pub cursor_blink: bool,
    pub font_ligatures: bool,
    pub allow_legacy_ssh_algorithms: bool,
    pub allow_ssh_v1: bool,
    pub drive_auto_sync_minutes: std::collections::BTreeMap<String, u16>,
    pub terminal_resources_enabled: bool,
    pub terminal_resources_seconds: u16,
    pub terminal_resources_opacity_percent: u8,
    pub host_reachability_enabled: bool,
    pub host_logo_detection_enabled: bool,
    pub host_reachability_seconds: u16,
}
impl Default for Preferences {
    fn default() -> Self {
        Self {
            terminal_theme: TerminalTheme::default(),
            local_shell: "auto".into(),
            terminal_font_size: 14,
            terminal_font: TerminalFont::default(),
            terminal_line_height_percent: 150,
            scrollback_lines: 5000,
            ui_font_size: 13,
            animations_enabled: true,
            show_hidden_files: false,
            startup_overview: true,
            update_channel: shellumi_core::update::UpdateChannel::default(),
            automatic_update_check: false,
            bell_mode: "both".to_string(),
            bell_volume: 70,
            copy_on_select: false,
            record_input_enabled: false,
            osc52_policy: "deny".to_string(),
            cursor_shape: "block".to_string(),
            cursor_blink: true,
            font_ligatures: false,
            allow_legacy_ssh_algorithms: false,
            allow_ssh_v1: false,
            drive_auto_sync_minutes: Default::default(),
            terminal_resources_enabled: false,
            terminal_resources_seconds: 5,
            terminal_resources_opacity_percent: 65,
            host_reachability_enabled: false,
            host_logo_detection_enabled: false,
            host_reachability_seconds: 30,
        }
    }
}
pub const DRIVE_AUTO_SYNC_INTERVALS: [u16; 4] = [5, 15, 30, 60];
pub const DRIVE_AUTO_SYNC_DEFAULT_MINUTES: u16 = 15;

pub const TERMINAL_RESOURCES_INTERVAL: std::ops::RangeInclusive<u16> = 5..=300;
pub const HOST_REACHABILITY_INTERVAL: std::ops::RangeInclusive<u16> = 15..=600;

impl Preferences {
    pub fn drive_auto_sync_interval(&self, vault: &str) -> Option<u16> {
        self.drive_auto_sync_minutes
            .get(vault)
            .copied()
            .filter(|minutes| DRIVE_AUTO_SYNC_INTERVALS.contains(minutes))
    }

    pub fn validate(&self) -> Result<(), String> {
        if !matches!(
            self.local_shell.as_str(),
            "auto" | "pwsh" | "powershell" | "cmd" | "git-bash" | "bash" | "zsh" | "fish"
        ) {
            return Err("Unsupported local shell profile.".into());
        }
        if !(10..=24).contains(&self.terminal_font_size) || !(11..=18).contains(&self.ui_font_size)
        {
            return Err("Font size is outside the supported range.".into());
        }
        if !(100..=50000).contains(&self.scrollback_lines) {
            return Err("Scrollback must be between 100 and 50,000 lines.".into());
        }
        if !(100..=200).contains(&self.terminal_line_height_percent) {
            return Err("Terminal line height must be between 100 and 200 percent.".into());
        }
        if self.bell_volume > 100 {
            return Err("Bell volume must be between 0 and 100.".into());
        }
        if !matches!(
            self.bell_mode.as_str(),
            "off" | "audible" | "visual" | "both"
        ) {
            return Err("Unsupported bell mode.".into());
        }
        if !matches!(
            self.osc52_policy.as_str(),
            "deny" | "prompt" | "allow_write"
        ) {
            return Err("Unsupported OSC 52 policy.".into());
        }
        if !matches!(self.cursor_shape.as_str(), "block" | "underline" | "beam") {
            return Err("Unsupported cursor shape.".into());
        }
        if self.terminal_resources_opacity_percent > 100 {
            return Err("Resource graph opacity must be between 0 and 100.".into());
        }
        if !TERMINAL_RESOURCES_INTERVAL.contains(&self.terminal_resources_seconds)
            || !HOST_REACHABILITY_INTERVAL.contains(&self.host_reachability_seconds)
        {
            return Err("Monitoring interval is outside the supported range.".into());
        }
        Ok(())
    }
    /// Reset only the selected category; vaults and credentials are unaffected.
    pub fn reset_category(&mut self, category: &str) -> bool {
        let defaults = Self::default();
        match category {
            "General" => {
                self.startup_overview = defaults.startup_overview;
                self.update_channel = defaults.update_channel;
                self.automatic_update_check = defaults.automatic_update_check;
            }
            "Appearance" => {
                self.ui_font_size = defaults.ui_font_size;
                self.animations_enabled = defaults.animations_enabled;
            }
            "Terminal" => {
                self.terminal_theme = defaults.terminal_theme;
                self.local_shell = defaults.local_shell;
                self.terminal_font_size = defaults.terminal_font_size;
                self.terminal_font = defaults.terminal_font;
                self.terminal_line_height_percent = defaults.terminal_line_height_percent;
                self.scrollback_lines = defaults.scrollback_lines;
                self.bell_mode = defaults.bell_mode;
                self.bell_volume = defaults.bell_volume;
                self.copy_on_select = defaults.copy_on_select;
                self.cursor_shape = defaults.cursor_shape;
                self.cursor_blink = defaults.cursor_blink;
                self.font_ligatures = defaults.font_ligatures;
            }
            "Files" => self.show_hidden_files = defaults.show_hidden_files,
            "Connections" => {
                self.allow_legacy_ssh_algorithms = defaults.allow_legacy_ssh_algorithms;
                self.allow_ssh_v1 = defaults.allow_ssh_v1;
            }
            "Security" => self.osc52_policy = defaults.osc52_policy,
            "Session Recording" => self.record_input_enabled = defaults.record_input_enabled,
            "Monitoring" => {
                self.terminal_resources_enabled = defaults.terminal_resources_enabled;
                self.terminal_resources_seconds = defaults.terminal_resources_seconds;
                self.terminal_resources_opacity_percent =
                    defaults.terminal_resources_opacity_percent;
                self.host_reachability_enabled = defaults.host_reachability_enabled;
                self.host_logo_detection_enabled = defaults.host_logo_detection_enabled;
                self.host_reachability_seconds = defaults.host_reachability_seconds;
            }
            _ => return false,
        }
        true
    }

    pub fn terminal_line_height(&self) -> f32 {
        f32::from(self.terminal_font_size) * f32::from(self.terminal_line_height_percent) / 100.0
    }

    fn path(database: &Path) -> PathBuf {
        database.with_extension("preferences.json")
    }
    pub fn load(database: &Path) -> Result<Self, String> {
        match std::fs::read(Self::path(database)) {
            Ok(bytes) => {
                let prefs: Self = serde_json::from_slice(&bytes).map_err(|e| e.to_string())?;
                prefs.validate()?;
                Ok(prefs)
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(Self::default()),
            Err(e) => Err(e.to_string()),
        }
    }
    pub fn save(&self, database: &Path) -> Result<(), String> {
        self.validate()?;
        let path = Self::path(database);
        let temporary = path.with_extension("json.tmp");
        std::fs::write(
            &temporary,
            serde_json::to_vec_pretty(self).map_err(|e| e.to_string())?,
        )
        .map_err(|e| e.to_string())?;
        std::fs::rename(temporary, path).map_err(|e| e.to_string())
    }
}
#[derive(Clone, Debug)]
pub enum Command {
    Refresh,
    ExportBackup {
        path: PathBuf,
        passphrase: shellumi_core::SecretString,
    },
    RestoreBackup {
        path: PathBuf,
        passphrase: shellumi_core::SecretString,
    },
    SaveGroup(shellumi_core::HostGroup),
    ImportHosts {
        config: String,
        default_user: String,
    },
    RevokeKnownHost {
        path: PathBuf,
        expected: String,
    },
    SaveSnippet {
        id: Option<i64>,
        snippet: Snippet,
    },
    DeleteSnippet(i64),
    SaveWorkspace {
        id: Option<i64>,
        name: String,
        description: String,
        layout: String,
        sessions: Vec<WorkspaceSession>,
    },
    DeleteWorkspace(i64),
    DuplicateWorkspace {
        id: i64,
        name: String,
    },
    SavePreferences(Preferences),
    ImportSnippets(String),
}
pub struct Snapshot {
    pub identities: Vec<crate::SavedIdentity>,
    pub hosts: Vec<crate::SavedHost>,
    pub groups: Vec<shellumi_core::HostGroup>,
    pub snippets: Vec<SavedSnippet>,
    pub snippet_packages: Vec<SnippetPackageRecord>,
    pub workspaces: Vec<SavedWorkspace>,
    pub preferences: Preferences,
}
pub async fn execute(database: &str, command: Command) -> Result<Snapshot, String> {
    execute_scoped(database, None, command).await
}

pub async fn execute_scoped(
    database: &str,
    vault_id: Option<&str>,
    command: Command,
) -> Result<Snapshot, String> {
    execute_scoped_with_key(database, vault_id, command, None).await
}

pub async fn execute_scoped_with_key(
    database: &str,
    vault_id: Option<&str>,
    command: Command,
    key: Option<&shellumi_core::VaultKey>,
) -> Result<Snapshot, String> {
    let resolved_key = if let Some(k) = key {
        Some(k.clone())
    } else if !crate::is_protected_vault_path(database) {
        None
    } else if let Some(vid) = vault_id {
        if let Ok(v) = shellumi_core::VaultId::new(vid) {
            let cred_store = shellumi_core::default_credential_store();
            shellumi_core::VaultKeyManager::retrieve_key(&*cred_store, &v)
                .ok()
                .flatten()
        } else {
            None
        }
    } else {
        let cred_store = shellumi_core::default_credential_store();
        if let Ok(v) = shellumi_core::VaultId::new(crate::LEGACY_LOCAL_VAULT_ID) {
            shellumi_core::VaultKeyManager::retrieve_key(&*cred_store, &v)
                .ok()
                .flatten()
        } else {
            None
        }
    };

    let mut store = HostStore::open_with_key(database, resolved_key.as_ref())
        .await
        .map_err(|e| e.to_string())?;
    let vid_str = if let Some(vid) = vault_id {
        if let Ok(v) = shellumi_core::VaultId::new(vid) {
            store.set_vault_id(v);
            Some(vid.to_string())
        } else {
            None
        }
    } else {
        None
    };

    let is_remote = if let Some(ref vid) = vid_str {
        if let Ok(Some(ctx)) = store.get_vault_context(vid).await {
            matches!(ctx.location(), shellumi_core::VaultLocation::Remote { .. })
        } else {
            false
        }
    } else {
        false
    };
    match command {
        Command::Refresh => {}
        Command::ExportBackup { path, passphrase } => {
            if passphrase.expose_secret().chars().count() < 12 {
                return Err("Use a backup passphrase with at least 12 characters.".into());
            }
            let data = if store
                .has_extended_groups()
                .await
                .map_err(|e| e.to_string())?
            {
                if is_remote {
                    return Err("Extended group backups require a local vault.".into());
                }
                let backup = store
                    .export_group_backup(passphrase.expose_secret())
                    .await
                    .map_err(|e| e.to_string())?;
                serde_json::to_vec_pretty(&backup)
            } else {
                let vault = store
                    .export_vault(passphrase.expose_secret(), "shellumi-desktop")
                    .await
                    .map_err(|e| e.to_string())?;
                serde_json::to_vec_pretty(&vault)
            }
            .map_err(|e| e.to_string())?;
            if data.len() > 50_000_000 {
                return Err("Backup exceeds the supported 50 MB restore limit.".into());
            }
            use std::io::Write;
            let parent = path
                .parent()
                .filter(|p| !p.as_os_str().is_empty())
                .unwrap_or(Path::new("."));
            let mut file = tempfile::NamedTempFile::new_in(parent).map_err(|e| e.to_string())?;
            file.write_all(&data).map_err(|e| e.to_string())?;
            file.as_file().sync_all().map_err(|e| e.to_string())?;
            file.persist_noclobber(&path).map_err(|e| {
                format!("Could not create backup (existing files are never overwritten): {e}")
            })?;
        }
        Command::RestoreBackup { path, passphrase } => {
            let metadata = std::fs::metadata(&path).map_err(|e| e.to_string())?;
            if !metadata.is_file() || metadata.len() > 50_000_000 {
                return Err("Backup must be a file smaller than 50 MB.".into());
            }
            let data: serde_json::Value =
                serde_json::from_slice(&std::fs::read(path).map_err(|e| e.to_string())?)
                    .map_err(|e| e.to_string())?;
            if data.get("format").is_some() {
                if is_remote {
                    return Err("Extended group backups require a local vault.".into());
                }
                let backup: crate::group_backup::GroupBackupFile =
                    serde_json::from_value(data).map_err(|e| e.to_string())?;
                store
                    .restore_group_backup(passphrase.expose_secret(), &backup)
                    .await
                    .map_err(|e| e.to_string())?;
            } else {
                let vault: shellumi_core::SyncVault =
                    serde_json::from_value(data).map_err(|e| e.to_string())?;
                store
                    .import_vault(passphrase.expose_secret(), &vault)
                    .await
                    .map_err(|e| e.to_string())?;
            }
        }
        Command::SaveGroup(group) => {
            if store
                .get_group(&group.name)
                .await
                .map_err(|e| e.to_string())?
                .is_some()
            {
                store
                    .update_group(&group)
                    .await
                    .map_err(|e| e.to_string())?;
            } else {
                store.add_group(&group).await.map_err(|e| e.to_string())?;
            }
        }
        Command::ImportHosts {
            config,
            default_user,
        } => {
            let entries = shellumi_core::parse_ssh_config(&config, Some(&default_user));
            if entries.is_empty() {
                return Err("No valid named hosts found. Include Host, HostName and User, or supply a default username.".into());
            }
            store
                .connection
                .execute("BEGIN IMMEDIATE", ())
                .await
                .map_err(|e| e.to_string())?;
            for entry in entries {
                if let Err(error) = store
                    .add(&entry.name, &entry.destination, None, &[], None, None)
                    .await
                {
                    let _ = store.connection.execute("ROLLBACK", ()).await;
                    return Err(error.to_string());
                }
            }
            store
                .connection
                .execute("COMMIT", ())
                .await
                .map_err(|e| e.to_string())?;
        }
        Command::RevokeKnownHost { path, expected } => {
            let metadata = std::fs::symlink_metadata(&path).map_err(|e| e.to_string())?;
            if metadata.file_type().is_symlink() || !metadata.is_file() {
                return Err("Refusing to rewrite a symlink or non-file trust store.".into());
            }
            let original = std::fs::read_to_string(&path).map_err(|e| e.to_string())?;
            if !original.lines().any(|line| line == expected) {
                return Err("The trust record changed. Refresh before revoking it.".into());
            }
            if expected.starts_with('@') {
                return Err(
                    "This record already has a trust marker. Edit it with OpenSSH tools.".into(),
                );
            }
            let updated = original
                .lines()
                .map(|line| {
                    if line == expected {
                        format!("@revoked {line}")
                    } else {
                        line.to_owned()
                    }
                })
                .collect::<Vec<_>>()
                .join("\n")
                + "\n";
            let temporary = path.with_extension("shellumi.tmp");
            std::fs::write(&temporary, updated).map_err(|e| e.to_string())?;
            std::fs::set_permissions(&temporary, metadata.permissions())
                .map_err(|e| e.to_string())?;
            std::fs::rename(temporary, path).map_err(|e| e.to_string())?;
        }
        Command::SaveSnippet { id, snippet } => {
            if let Some(id) = id {
                store
                    .update_snippet(id, &snippet)
                    .await
                    .map_err(|e| e.to_string())?;
            } else {
                store
                    .add_snippet(&snippet)
                    .await
                    .map_err(|e| e.to_string())?;
            }
            if is_remote {
                if let Some(ref vid) = vid_str {
                    let payload = crate::SyncSnippetPayload {
                        name: snippet.name.clone(),
                        command: snippet.command.clone(),
                        description: snippet.description.clone(),
                        tags: snippet.tags.clone(),
                    };
                    let json = serde_json::to_string(&payload).ok();
                    let _ = store
                        .record_pending_mutation(
                            vid,
                            &snippet.name,
                            "snippet",
                            0,
                            false,
                            json.as_deref(),
                        )
                        .await;
                }
            }
        }
        Command::DeleteSnippet(id) => {
            let snippet_name = store.get_snippet(id).await.ok().flatten().map(|s| s.name);
            let deleted = store.delete_snippet(id).await.map_err(|e| e.to_string())?;
            if is_remote && deleted {
                if let (Some(ref vid), Some(sname)) = (&vid_str, snippet_name) {
                    let _ = store
                        .record_pending_mutation(vid, &sname, "snippet", 0, true, None)
                        .await;
                }
            }
        }
        Command::SaveWorkspace {
            id,
            name,
            description,
            layout,
            sessions,
        } => {
            if shellumi_core::WorkspaceLayout::parse(&layout).is_none() {
                return Err("Invalid workspace layout.".into());
            }
            if let Some(id) = id {
                store
                    .update_workspace(id, &name, Some(&description), &layout, &sessions, &[])
                    .await
                    .map_err(|e| e.to_string())?;
            } else {
                store
                    .add_workspace(&name, Some(&description), &layout, &sessions, &[])
                    .await
                    .map_err(|e| e.to_string())?;
            }
            if is_remote {
                if let Some(ref vid) = vid_str {
                    let payload = crate::SyncWorkspacePayload {
                        name: name.clone(),
                        description: if description.is_empty() {
                            None
                        } else {
                            Some(description.clone())
                        },
                        layout: layout.clone(),
                        sessions: sessions.clone(),
                        tags: vec![],
                    };
                    let json = serde_json::to_string(&payload).ok();
                    let _ = store
                        .record_pending_mutation(vid, &name, "workspace", 0, false, json.as_deref())
                        .await;
                }
            }
        }
        Command::DeleteWorkspace(id) => {
            let ws_name = store.get_workspace(id).await.ok().flatten().map(|w| w.name);
            let deleted = store
                .delete_workspace(id)
                .await
                .map_err(|e| e.to_string())?;
            if is_remote && deleted {
                if let (Some(ref vid), Some(wname)) = (&vid_str, ws_name) {
                    let _ = store
                        .record_pending_mutation(vid, &wname, "workspace", 0, true, None)
                        .await;
                }
            }
        }
        Command::DuplicateWorkspace { id, name } => {
            store
                .duplicate_workspace(id, &name)
                .await
                .map_err(|e| e.to_string())?;
            if is_remote {
                if let Some(ref vid) = vid_str {
                    if let Ok(Some(ws)) = store.get_workspace_by_name(&name).await {
                        let payload = crate::SyncWorkspacePayload {
                            name: ws.name.clone(),
                            description: ws.description.clone(),
                            layout: ws.layout.clone(),
                            sessions: ws.sessions.clone(),
                            tags: ws.tags.clone(),
                        };
                        let json = serde_json::to_string(&payload).ok();
                        let _ = store
                            .record_pending_mutation(
                                vid,
                                &name,
                                "workspace",
                                0,
                                false,
                                json.as_deref(),
                            )
                            .await;
                    }
                }
            }
        }
        Command::SavePreferences(prefs) => prefs.save(Path::new(database))?,
        Command::ImportSnippets(json) => {
            let snippets = store
                .import_snippet_transfer(&json)
                .await
                .map_err(|e| e.to_string())?;
            if is_remote {
                if let Some(ref vid) = vid_str {
                    for snippet in snippets {
                        let payload = crate::SyncSnippetPayload {
                            name: snippet.name.clone(),
                            command: snippet.command.clone(),
                            description: snippet.description.clone(),
                            tags: snippet.tags.clone(),
                        };
                        let json = serde_json::to_string(&payload).ok();
                        let _ = store
                            .record_pending_mutation(
                                vid,
                                &snippet.name,
                                "snippet",
                                0,
                                false,
                                json.as_deref(),
                            )
                            .await;
                    }
                }
            }
        }
    }
    Ok(Snapshot {
        identities: store.list_identities().await.map_err(|e| e.to_string())?,
        hosts: store.list().await.map_err(|e| e.to_string())?,
        groups: store.list_groups().await.map_err(|e| e.to_string())?,
        snippets: store.list_snippets().await.map_err(|e| e.to_string())?,
        snippet_packages: store
            .list_snippet_packages()
            .await
            .map_err(|e| e.to_string())?,
        workspaces: store.list_workspaces().await.map_err(|e| e.to_string())?,
        preferences: Preferences::load(Path::new(database))?,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    #[tokio::test]
    async fn snippet_package_import_does_not_replace_an_existing_snippet() {
        use shellumi_core::snippet::{export_snippet_package, snippet_package_name};
        let dir = tempfile::tempdir().unwrap();
        let file = dir.path().join("packages.db");
        let path = file.to_str().unwrap();
        let first = Snippet::new("First", "pwd", None, &[]).unwrap();
        let json = export_snippet_package("Tools", std::slice::from_ref(&first)).unwrap();
        execute(path, Command::ImportSnippets(json)).await.unwrap();
        let refreshed = execute(path, Command::Refresh).await.unwrap();
        assert_eq!(
            snippet_package_name(&refreshed.snippets[0].tags).as_deref(),
            Some("Tools")
        );
        let second = Snippet::new("New", "uptime", None, &[]).unwrap();
        let collision = export_snippet_package("Other", &[second, first]).unwrap();
        assert!(execute(path, Command::ImportSnippets(collision))
            .await
            .is_err());
        let refreshed = execute(path, Command::Refresh).await.unwrap();
        assert_eq!(refreshed.snippets.len(), 1);
        assert_eq!(
            snippet_package_name(&refreshed.snippets[0].tags).as_deref(),
            Some("Tools")
        );
    }

    #[tokio::test]
    async fn desktop_edits_survive_reopen_and_invalid_packages_do_not_partially_import() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("shellumi.db");
        let path = path.to_str().unwrap();
        let snippet = Snippet::new("Inspect", "echo {{name:-world}}", None, &[]).unwrap();
        let state = execute(path, Command::SaveSnippet { id: None, snippet })
            .await
            .unwrap();
        let id = state.snippets[0].id;
        let updated = Snippet::new("Updated", "uptime", None, &[]).unwrap();
        execute(
            path,
            Command::SaveSnippet {
                id: Some(id),
                snippet: updated,
            },
        )
        .await
        .unwrap();
        assert_eq!(
            execute(path, Command::Refresh).await.unwrap().snippets[0].command,
            "uptime"
        );
        let invalid = r#"[{"name":"Valid","command":"pwd","description":null,"tags":[],"variables":[]},{"name":"","command":"pwd","description":null,"tags":[],"variables":[]}]"#;
        assert!(execute(path, Command::ImportSnippets(invalid.into()))
            .await
            .is_err());
        assert_eq!(
            execute(path, Command::Refresh)
                .await
                .unwrap()
                .snippets
                .len(),
            1
        );
        let preferences = Preferences {
            terminal_font_size: 18,
            show_hidden_files: true,
            ..Preferences::default()
        };
        execute(path, Command::SavePreferences(preferences.clone()))
            .await
            .unwrap();
        assert_eq!(
            execute(path, Command::Refresh).await.unwrap().preferences,
            preferences
        );
        execute(path, Command::DeleteSnippet(id)).await.unwrap();
        assert!(execute(path, Command::Refresh)
            .await
            .unwrap()
            .snippets
            .is_empty());
    }
    #[test]
    fn device_monitoring_is_opt_in_and_intervals_are_bounded() {
        let mut prefs: Preferences = serde_json::from_str("{}").unwrap();
        assert!(!prefs.terminal_resources_enabled);
        assert!(!prefs.host_reachability_enabled);
        assert!(!prefs.host_logo_detection_enabled);
        assert_eq!(prefs.terminal_resources_seconds, 5);
        assert_eq!(prefs.host_reachability_seconds, 30);
        prefs.terminal_resources_seconds = 1;
        assert!(prefs.validate().is_err());
        prefs.terminal_resources_seconds = 90;
        prefs.host_reachability_seconds = 601;
        assert!(prefs.validate().is_err());
        prefs.host_reachability_enabled = true;
        assert!(prefs.reset_category("Monitoring"));
        assert!(!prefs.host_reachability_enabled);
        assert!(prefs.validate().is_ok());
    }

    #[test]
    fn invalid_preferences_are_rejected_without_replacing_existing_settings() {
        let dir = tempfile::tempdir().unwrap();
        let db = dir.path().join("test.db");
        Preferences::default().save(&db).unwrap();
        assert!(Preferences {
            scrollback_lines: usize::MAX,
            ..Preferences::default()
        }
        .save(&db)
        .is_err());
        assert!(Preferences {
            bell_mode: "invalid".into(),
            ..Preferences::default()
        }
        .validate()
        .is_err());
        // Legacy preferences JSON without new fields migrates cleanly via serde(default)
        std::fs::write(
            db.with_extension("preferences.json"),
            br#"{"terminal_font_size":16,"scrollback_lines":8000,"ui_font_size":13,"show_hidden_files":true,"startup_overview":false}"#,
        )
        .unwrap();
        let migrated = Preferences::load(&db).unwrap();
        assert_eq!(migrated.terminal_font_size, 16);
        assert_eq!(migrated.bell_mode, "both");
        assert!(!migrated.record_input_enabled);
        assert_eq!(migrated.osc52_policy, "deny");
    }
    #[tokio::test]
    async fn workspace_editor_supports_reopen_rename_duplicate_and_delete() {
        let dir = tempfile::tempdir().unwrap();
        let db = dir.path().join("local.db");
        let db = db.to_str().unwrap();
        let sessions = vec![WorkspaceSession {
            name: "Local".into(),
            kind: shellumi_core::WorkspaceSessionKind::Local,
            destination: None,
            host_id: None,
            startup_command: None,
            working_directory: None,
            pane_index: 0,
            excluded_from_broadcast: false,
        }];
        let snapshot = execute(
            db,
            Command::SaveWorkspace {
                id: None,
                name: "Operations".into(),
                description: "Local sessions".into(),
                layout: "vertical".into(),
                sessions: sessions.clone(),
            },
        )
        .await
        .unwrap();
        let id = snapshot.workspaces[0].id;
        execute(
            db,
            Command::SaveWorkspace {
                id: Some(id),
                name: "Renamed".into(),
                description: "Edited".into(),
                layout: "grid".into(),
                sessions,
            },
        )
        .await
        .unwrap();
        let snapshot = execute(
            db,
            Command::DuplicateWorkspace {
                id,
                name: "Copy".into(),
            },
        )
        .await
        .unwrap();
        assert_eq!(snapshot.workspaces.len(), 2);
        assert!(snapshot
            .workspaces
            .iter()
            .any(|w| w.name == "Renamed" && w.layout == "grid"));
        execute(db, Command::DeleteWorkspace(id)).await.unwrap();
        let reopened = execute(db, Command::Refresh).await.unwrap();
        assert_eq!(reopened.workspaces.len(), 1);
        assert_eq!(reopened.workspaces[0].name, "Copy");
    }
    #[tokio::test]
    async fn trust_revocation_rejects_stale_records_and_marks_matching_key() {
        let dir = tempfile::tempdir().unwrap();
        let db = dir.path().join("local.db");
        let db = db.to_str().unwrap();
        let trust = dir.path().join("known_hosts");
        let original = "example.org ssh-ed25519 AAAATEST";
        std::fs::write(&trust, format!("{original}\n")).unwrap();
        assert!(execute(
            db,
            Command::RevokeKnownHost {
                path: trust.clone(),
                expected: "stale record".into()
            }
        )
        .await
        .is_err());
        assert_eq!(
            std::fs::read_to_string(&trust).unwrap(),
            format!("{original}\n")
        );
        execute(
            db,
            Command::RevokeKnownHost {
                path: trust.clone(),
                expected: original.into(),
            },
        )
        .await
        .unwrap();
        assert_eq!(
            std::fs::read_to_string(trust).unwrap(),
            format!("@revoked {original}\n")
        );
    }
    #[tokio::test]
    async fn host_import_and_group_defaults_are_persistent() {
        let dir = tempfile::tempdir().unwrap();
        let db = dir.path().join("local.db");
        let db = db.to_str().unwrap();
        let group = shellumi_core::HostGroup::new(
            "Production",
            Some("deploy"),
            Some(2222),
            &["production".into()],
        )
        .unwrap();
        execute(db, Command::SaveGroup(group)).await.unwrap();
        let config = "Host api\n HostName 192.0.2.1\n Port 2200\n";
        execute(
            db,
            Command::ImportHosts {
                config: config.into(),
                default_user: "ubuntu".into(),
            },
        )
        .await
        .unwrap();
        let reopened = execute(db, Command::Refresh).await.unwrap();
        assert_eq!(reopened.hosts.len(), 1);
        assert_eq!(reopened.hosts[0].destination.port().get(), 2200);
        assert_eq!(
            reopened.groups[0].default_username.as_deref(),
            Some("deploy")
        );
        let updated =
            shellumi_core::HostGroup::new("Production", Some("admin"), None, &[]).unwrap();
        let snapshot = execute(db, Command::SaveGroup(updated)).await.unwrap();
        assert_eq!(snapshot.groups.len(), 1);
        assert_eq!(
            snapshot.groups[0].default_username.as_deref(),
            Some("admin")
        );
    }
    #[tokio::test]
    async fn encrypted_desktop_backup_roundtrips_without_plaintext_or_overwriting_files() {
        let dir = tempfile::tempdir().unwrap();
        let db = dir.path().join("source.db");
        let db = db.to_str().unwrap();
        execute(
            db,
            Command::SaveSnippet {
                id: None,
                snippet: Snippet::new("Inspect", "echo backup-test-value", None, &[]).unwrap(),
            },
        )
        .await
        .unwrap();
        let backup = dir.path().join("backup.json");
        let secret = shellumi_core::SecretString::new("desktop-test-passphrase".into());
        execute(
            db,
            Command::ExportBackup {
                path: backup.clone(),
                passphrase: secret.clone(),
            },
        )
        .await
        .unwrap();
        let encrypted = std::fs::read_to_string(&backup).unwrap();
        assert!(!encrypted.contains("backup-test-value"));
        assert!(execute(
            db,
            Command::ExportBackup {
                path: backup.clone(),
                passphrase: secret.clone()
            }
        )
        .await
        .is_err());
        assert_eq!(std::fs::read_to_string(&backup).unwrap(), encrypted);
        let restored = dir.path().join("restored.db");
        let restored = restored.to_str().unwrap();
        assert!(execute(
            restored,
            Command::RestoreBackup {
                path: backup.clone(),
                passphrase: shellumi_core::SecretString::new("wrong secret".into())
            }
        )
        .await
        .is_err());
        assert!(execute(restored, Command::Refresh)
            .await
            .unwrap()
            .snippets
            .is_empty());
        let state = execute(
            restored,
            Command::RestoreBackup {
                path: backup,
                passphrase: secret,
            },
        )
        .await
        .unwrap();
        assert_eq!(state.snippets[0].command, "echo backup-test-value");
    }
}

#[derive(Clone, Debug)]
pub struct PublicSshRecord {
    pub name: String,
    pub key_type: String,
    pub public_key: String,
    pub fingerprint: String,
    pub path: PathBuf,
    pub trust_record: Option<String>,
}
/// Reads public metadata only. Private key material is never loaded.
pub fn public_ssh_records(home: &Path, keys: bool) -> Result<Vec<PublicSshRecord>, String> {
    let ssh = home.join(".ssh");
    if keys {
        let entries = match std::fs::read_dir(&ssh) {
            Ok(entries) => entries,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(Vec::new()),
            Err(e) => return Err(e.to_string()),
        };
        let mut records = Vec::new();
        for entry in entries {
            let path = entry.map_err(|e| e.to_string())?.path();
            if path.extension().is_none_or(|ext| ext != "pub") {
                continue;
            }
            let metadata = std::fs::metadata(&path).map_err(|e| e.to_string())?;
            if !metadata.is_file() || metadata.len() > 65536 {
                continue;
            }
            let public_key = std::fs::read_to_string(&path).map_err(|e| e.to_string())?;
            let output = shellumi_core::process::background_command("ssh-keygen")
                .arg("-l")
                .arg("-f")
                .arg(&path)
                .output()
                .map_err(|e| e.to_string())?;
            if !output.status.success() {
                continue;
            }
            records.push(PublicSshRecord {
                name: path
                    .file_name()
                    .unwrap_or_default()
                    .to_string_lossy()
                    .into_owned(),
                key_type: public_key
                    .split_whitespace()
                    .next()
                    .unwrap_or("")
                    .to_owned(),
                fingerprint: String::from_utf8_lossy(&output.stdout).trim().to_owned(),
                public_key,
                path,
                trust_record: None,
            });
        }
        records.sort_by(|a, b| a.name.cmp(&b.name));
        Ok(records)
    } else {
        let path = ssh.join("known_hosts");
        let text = match std::fs::read_to_string(&path) {
            Ok(text) => text,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(Vec::new()),
            Err(e) => return Err(e.to_string()),
        };
        Ok(shellumi_core::parse_known_hosts(&text)
            .into_iter()
            .map(|entry| PublicSshRecord {
                name: entry.hosts.join(", "),
                key_type: entry.key_type.clone(),
                public_key: format!("{} {}", entry.key_type, entry.key_base64),
                fingerprint: format!(
                    "{} · {}",
                    shellumi_core::fingerprint_public_key(&format!(
                        "{} {}",
                        entry.key_type, entry.key_base64
                    ))
                    .unwrap_or_else(|_| "Invalid key encoding".into()),
                    if entry.marker == Some(shellumi_core::HostKeyMarker::Revoked) {
                        "Revoked"
                    } else {
                        "Stored trust record"
                    }
                ),
                path: path.clone(),
                trust_record: text
                    .lines()
                    .nth(entry.line_number.saturating_sub(1))
                    .map(str::to_owned),
            })
            .collect())
    }
}

/// Resolve metadata on a background task. Explicit host identity takes precedence
/// over group inheritance; deleted references fail instead of selecting another account.
pub async fn resolve_connection(
    database: &str,
    host_id: i64,
) -> Result<shellumi_core::connection::ConnectionPlan, String> {
    resolve_connection_with_key(database, host_id, None, None).await
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ResolvedAuthSource {
    SavedIdentity(i64),
    HostSpecific,
    InheritedGroup(i64),
    AskOnConnect,
    NoAuthentication,
}

#[derive(Clone, Debug)]
pub struct ResolvedProtocolAuth {
    pub source: ResolvedAuthSource,
    pub protocol: shellumi_core::ConnectionProtocol,
    pub identity: Option<shellumi_core::Identity>,
    pub group: Option<shellumi_core::HostGroup>,
}

/// Shared typed authentication resolver used across SSH, SFTP, Mosh, RDP, VNC, Telnet, Serial, and Local.
pub async fn resolve_protocol_auth(
    store: &HostStore,
    host: &crate::SavedHost,
    cred_store: &dyn shellumi_core::CredentialStore,
) -> Result<ResolvedProtocolAuth, String> {
    let proto = host.protocol();
    if host.auth_dependency_unresolved {
        return Err(format!(
            "Host '{}' has an unresolved synchronized identity dependency ({}). Sync or assign an identity before connecting.",
            host.name,
            host.unresolved_identity_name
                .as_deref()
                .unwrap_or("pending")
        ));
    }
    if crate::host_password::has_marker(host.protocol_config.as_deref()) {
        return Err("This host requires the vault-aware Remote Desktop password resolver.".into());
    }
    let caps = shellumi_core::ProtocolCapabilities::for_protocol(proto);
    let chain = match host.group_name.as_deref() {
        Some(name) => store.group_chain(name).await.map_err(|e| e.to_string())?,
        None => Vec::new(),
    };
    let group = chain.split_first().map(|(nearest, parents)| {
        let mut effective = nearest.clone();
        for parent in parents {
            effective.inherit_from(parent);
        }
        effective
    });

    let cfg_map = host
        .protocol_config
        .as_deref()
        .and_then(|s| serde_json::from_str::<serde_json::Map<String, serde_json::Value>>(s).ok())
        .unwrap_or_default();
    let cfg_str = |k: &str| {
        cfg_map
            .get(k)
            .and_then(|v| v.as_str())
            .filter(|s| !s.is_empty())
            .map(ToString::to_string)
    };
    let auth_mode = cfg_str("auth_mode");
    let host_secret_ref = cfg_str("host_secret_ref");
    let host_key_path = cfg_str("host_key_path");
    let host_passphrase_ref = cfg_str("host_passphrase_ref");
    let vault_store = shellumi_core::VaultCredentialStore::new(cred_store, &store.host_vault_id);

    let validate_identity = |ident: &shellumi_core::Identity| -> Result<(), String> {
        if !caps.is_auth_method_compatible(&ident.auth_method) {
            return Err(format!(
                "Identity '{}' ({}) is not compatible with {}.",
                ident.name, ident.auth_method, proto
            ));
        }
        for r in [&ident.password_secret_ref, &ident.passphrase_secret_ref]
            .into_iter()
            .flatten()
        {
            if r.starts_with("keychain://") {
                vault_store
                    .validate_reference(r)
                    .map_err(|e| format!("Invalid identity credential reference: {e}"))?;
            }
        }
        Ok(())
    };

    if let Some(id) = host.identity_id {
        let ident = store
            .get_identity(id)
            .await
            .map_err(|e| e.to_string())?
            .ok_or("Selected identity no longer exists.")?
            .to_identity();
        validate_identity(&ident)?;
        return Ok(ResolvedProtocolAuth {
            source: ResolvedAuthSource::SavedIdentity(id),
            protocol: proto,
            identity: Some(ident),
            group,
        });
    }

    if host_secret_ref.is_some() || host_key_path.is_some() || host_passphrase_ref.is_some() {
        for r in [&host_secret_ref, &host_passphrase_ref]
            .into_iter()
            .flatten()
        {
            vault_store
                .validate_reference(r)
                .map_err(|e| format!("Invalid host credential reference: {e}"))?;
        }
        let auth_method = if host_key_path.is_some() {
            shellumi_core::AuthMethod::PublicKey {
                key_name: host.name.clone(),
            }
        } else {
            shellumi_core::AuthMethod::Password
        };
        if !caps.is_auth_method_compatible(&auth_method) {
            return Err(format!(
                "Host-specific {} credential is not compatible with {}.",
                auth_method, proto
            ));
        }
        return Ok(ResolvedProtocolAuth {
            source: ResolvedAuthSource::HostSpecific,
            protocol: proto,
            identity: Some(shellumi_core::Identity {
                id: 0,
                name: format!("{} (host-specific)", host.name),
                username: host.destination.username().to_string(),
                auth_method,
                password_secret_ref: host_secret_ref,
                key_path: host_key_path,
                passphrase_secret_ref: host_passphrase_ref,
                certificate_path: None,
                tags: Vec::new(),
                comment: None,
                created_at: None,
                updated_at: None,
            }),
            group,
        });
    }

    if auth_mode.as_deref() == Some("ask") {
        // Explicit Ask on Connect must never silently fall back to group inheritance.
        return Ok(ResolvedProtocolAuth {
            source: ResolvedAuthSource::AskOnConnect,
            protocol: proto,
            identity: None,
            group,
        });
    }

    if auth_mode.as_deref() == Some("no_auth") {
        if !caps.allows_no_auth {
            return Err(format!("{proto} does not allow No Authentication."));
        }
        return Ok(ResolvedProtocolAuth {
            source: ResolvedAuthSource::NoAuthentication,
            protocol: proto,
            identity: None,
            group,
        });
    }

    if auth_mode.as_deref() != Some("inherit_group")
        && cfg_map
            .get("local_credentials_required")
            .and_then(|v| v.as_bool())
            == Some(true)
        && host_secret_ref.is_none()
        && host_key_path.is_none()
        && host_passphrase_ref.is_none()
    {
        return Err(format!(
            "Device-local credentials are required for synchronized host '{}'. Open Host Settings to configure credentials on this device.",
            host.name
        ));
    }

    if caps.allows_group_inheritance {
        for ancestor in &chain {
            if store
                .is_group_auth_dependency_unresolved(&ancestor.name)
                .await
                .map_err(|e| e.to_string())?
            {
                return Err("Group has an unresolved synchronized identity dependency. Sync or assign an identity before connecting.".into());
            }
            let Some(group_identity_id) = ancestor.identity_for_protocol(proto) else {
                continue;
            };
            let ident = store
                .get_identity(group_identity_id)
                .await
                .map_err(|e| e.to_string())?
                .ok_or("Group identity no longer exists.")?
                .to_identity();
            if !caps.is_auth_method_compatible(&ident.auth_method) {
                tracing::debug!(
                    ?proto,
                    "Skipping a group identity for a different authentication method"
                );
                continue;
            }
            validate_identity(&ident)?;
            return Ok(ResolvedProtocolAuth {
                source: ResolvedAuthSource::InheritedGroup(group_identity_id),
                protocol: proto,
                identity: Some(ident),
                group,
            });
        }
    }

    Ok(ResolvedProtocolAuth {
        source: if !caps.allows_ask_on_connect && caps.allows_no_auth {
            ResolvedAuthSource::NoAuthentication
        } else {
            ResolvedAuthSource::AskOnConnect
        },
        protocol: proto,
        identity: None,
        group,
    })
}

fn uses_explicit_inherited_vault_password(
    host: &crate::SavedHost,
    source: &ResolvedAuthSource,
    identity: Option<&shellumi_core::Identity>,
) -> bool {
    matches!(source, ResolvedAuthSource::InheritedGroup(_))
        && identity.is_some_and(|ident| {
            ident.password_secret_ref.as_deref() == Some(crate::VAULT_IDENTITY_PASSWORD_MARKER)
        })
        && crate::PortableProtocolSettings::from_local_json(host.protocol_config.as_deref())
            .and_then(|settings| settings.auth_mode)
            .as_deref()
            == Some("inherit_group")
}

/// Resolve saved/inherited RDP or VNC credentials through the unified protocol auth resolver.
pub async fn resolve_remote_desktop_auth_with_key(
    database: &str,
    host_id: i64,
    active_vault_id: Option<&str>,
    vault_key: Option<&shellumi_core::VaultKey>,
) -> Result<(Option<String>, Option<String>, ResolvedAuthSource), String> {
    let resolved_key = if let Some(k) = vault_key {
        Some(k.clone())
    } else if let Some(vid) = active_vault_id {
        if let Ok(v) = shellumi_core::VaultId::new(vid) {
            let cred_store = shellumi_core::default_credential_store();
            shellumi_core::VaultKeyManager::retrieve_key(&*cred_store, &v)
                .ok()
                .flatten()
        } else {
            None
        }
    } else {
        None
    };

    let mut store = HostStore::open_with_key(database, resolved_key.as_ref())
        .await
        .map_err(|e| e.to_string())?;
    if let Some(vid) = active_vault_id {
        if let Ok(v) = shellumi_core::VaultId::new(vid) {
            store.set_vault_id(v);
        }
    }
    let host = store
        .get_host(host_id)
        .await
        .map_err(|e| e.to_string())?
        .ok_or("Host no longer exists.")?;
    let proto = host.protocol();
    if proto != shellumi_core::ConnectionProtocol::Rdp
        && proto != shellumi_core::ConnectionProtocol::Vnc
    {
        return Err("The selected host is not a remote desktop host.".into());
    }
    if !host.auth_dependency_unresolved {
        if let Some(password) = store
            .resolve_vault_host_password(&host, resolved_key.as_ref())
            .await
            .map_err(|e| e.to_string())?
        {
            let username = host.destination.username();
            let username = (!username.is_empty() && username != "-").then(|| username.to_owned());
            return Ok((
                username,
                Some(password.expose_secret().to_owned()),
                ResolvedAuthSource::HostSpecific,
            ));
        }
    }
    let cred_store = shellumi_core::default_credential_store();
    let resolved = resolve_protocol_auth(&store, &host, cred_store.as_ref()).await?;
    if let Some(ident) = resolved.identity {
        let explicit = host.destination.username();
        let uname = if proto == shellumi_core::ConnectionProtocol::Rdp
            && matches!(resolved.source, ResolvedAuthSource::InheritedGroup(_))
            && !uses_explicit_inherited_vault_password(&host, &resolved.source, Some(&ident))
            && !matches!(
                explicit,
                "" | "-" | shellumi_core::group::INHERITED_USERNAME
            ) {
            Some(explicit.to_string())
        } else if ident.username.is_empty() || ident.username == "-" {
            None
        } else {
            Some(ident.username.clone())
        };
        let pwd = match ident.password_secret_ref.as_deref() {
            Some(crate::VAULT_IDENTITY_PASSWORD_MARKER) => {
                if proto == shellumi_core::ConnectionProtocol::Rdp
                    && matches!(resolved.source, ResolvedAuthSource::InheritedGroup(_))
                    && uname.as_deref() != Some(ident.username.as_str())
                {
                    tracing::debug!(
                        "Prompting instead of using a vault password for a different RDP username"
                    );
                    return Ok((uname, None, ResolvedAuthSource::AskOnConnect));
                }
                if !matches!(
                    resolved.source,
                    ResolvedAuthSource::SavedIdentity(_) | ResolvedAuthSource::InheritedGroup(_)
                ) {
                    return Err("This credential must belong to a saved vault identity.".into());
                }
                Some(
                    store
                        .resolve_active_identity_password(
                            ident.id,
                            &ident.username,
                            resolved_key.as_ref(),
                        )
                        .await
                        .map_err(|e| e.to_string())?
                        .expose_secret()
                        .to_owned(),
                )
            }
            Some(_) => {
                tracing::debug!("Ignoring a retired device-stored remote desktop password");
                return Ok((uname, None, ResolvedAuthSource::AskOnConnect));
            }
            None => None,
        };
        Ok((uname, pwd, resolved.source))
    } else {
        Ok((None, None, resolved.source))
    }
}

pub async fn resolve_connection_with_key(
    database: &str,
    host_id: i64,
    active_vault_id: Option<&str>,
    key: Option<&shellumi_core::VaultKey>,
) -> Result<shellumi_core::connection::ConnectionPlan, String> {
    match resolve_saved_ssh_launch(database, host_id, active_vault_id, key, false).await? {
        SavedSshLaunch::Standard(plan) => Ok(*plan),
        SavedSshLaunch::Imported(_) => Err(IMPORTED_SSH_UNSUPPORTED.into()),
    }
}

const IMPORTED_SSH_UNSUPPORTED: &str =
    "This connection mode cannot use imported SSH keys. Open the saved host directly in a new SSH tab.";

pub enum SavedSshLaunch {
    Standard(Box<shellumi_core::connection::ConnectionPlan>),
    Imported(Box<ImportedSavedSsh>),
}

/// Holds only the original, independently encrypted container. Do not retain it
/// beyond connection preparation, or make it available to non-terminal callers.
pub struct ImportedSavedSsh {
    destination: shellumi_core::SshDestination,
    identity: shellumi_core::Identity,
    legacy_rsa: bool,
    armored: zeroize::Zeroizing<Vec<u8>>,
}

impl ImportedSavedSsh {
    /// Call only after secure, owner-only temporary custody is established.
    pub fn prepare(
        mut self,
        materialize: impl FnOnce(&[u8]) -> Result<String, String>,
    ) -> Result<shellumi_core::connection::ConnectionPlan, String> {
        self.identity.key_path = Some(materialize(&self.armored)?);
        shellumi_core::connection::ConnectionPlan::new(self.destination, Some(&self.identity), None)
            .map(|plan| plan.with_legacy_rsa_host_key(self.legacy_rsa))
    }
}

/// Opt-in resolution used by a direct, interactive SSH tab. Other consumers
/// must use the ordinary resolver, which rejects imported keys explicitly.
pub async fn resolve_interactive_saved_ssh(
    database: &str,
    host_id: i64,
    active_vault_id: &str,
    key: Option<&shellumi_core::VaultKey>,
) -> Result<SavedSshLaunch, String> {
    resolve_saved_ssh_launch(database, host_id, Some(active_vault_id), key, true).await
}

async fn resolve_saved_ssh_launch(
    database: &str,
    host_id: i64,
    active_vault_id: Option<&str>,
    key: Option<&shellumi_core::VaultKey>,
    interactive: bool,
) -> Result<SavedSshLaunch, String> {
    let resolved_key = if let Some(k) = key {
        Some(k.clone())
    } else if !crate::is_protected_vault_path(database) {
        None
    } else if let Some(vid) = active_vault_id {
        if let Ok(v) = shellumi_core::VaultId::new(vid) {
            let cred_store = shellumi_core::default_credential_store();
            shellumi_core::VaultKeyManager::retrieve_key(&*cred_store, &v)
                .ok()
                .flatten()
        } else {
            None
        }
    } else {
        let cred_store = shellumi_core::default_credential_store();
        if let Ok(v) = shellumi_core::VaultId::new(crate::LEGACY_LOCAL_VAULT_ID) {
            shellumi_core::VaultKeyManager::retrieve_key(&*cred_store, &v)
                .ok()
                .flatten()
        } else {
            None
        }
    };

    let mut store = HostStore::open_with_key(database, resolved_key.as_ref())
        .await
        .map_err(|e| e.to_string())?;
    if let Some(vid) = active_vault_id {
        if let Ok(v) = shellumi_core::VaultId::new(vid) {
            store.set_vault_id(v);
        }
    }
    let host = store
        .get_host(host_id)
        .await
        .map_err(|e| e.to_string())?
        .ok_or("Host no longer exists.")?;
    resolve_ssh_launch(&store, &host, resolved_key.as_ref(), interactive).await
}

/// Resolve SSH credentials from a host already loaded from this open vault.
/// Workspace panes reuse the vault connection instead of reopening it per pane.
pub async fn resolve_ssh_for_saved_host(
    store: &HostStore,
    host: &crate::SavedHost,
    key: Option<&shellumi_core::VaultKey>,
) -> Result<shellumi_core::connection::ConnectionPlan, String> {
    match resolve_ssh_launch(store, host, key, false).await? {
        SavedSshLaunch::Standard(plan) => Ok(*plan),
        SavedSshLaunch::Imported(_) => Err(IMPORTED_SSH_UNSUPPORTED.into()),
    }
}

async fn resolve_ssh_launch(
    store: &HostStore,
    host: &crate::SavedHost,
    key: Option<&shellumi_core::VaultKey>,
    interactive: bool,
) -> Result<SavedSshLaunch, String> {
    let proto = host.protocol();
    if proto != shellumi_core::ConnectionProtocol::Ssh
        && proto != shellumi_core::ConnectionProtocol::Mosh
    {
        return Err("The selected host does not use SSH authentication.".into());
    }
    let legacy_rsa =
        shellumi_core::connection::legacy_rsa_host_key_enabled(host.protocol_config.as_deref());
    if crate::host_password::has_marker(host.protocol_config.as_deref()) {
        if host.auth_dependency_unresolved {
            return Err("The host has an unresolved authentication dependency.".into());
        }
        let password = store
            .resolve_vault_host_password(host, key)
            .await
            .map_err(|error| error.to_string())?
            .ok_or("The vault host password is missing.")?;
        return shellumi_core::connection::ConnectionPlan::new_vault_password(
            host.destination.clone(),
            host.jump_host.as_deref(),
            password,
        )
        .map(|plan| SavedSshLaunch::Standard(Box::new(plan.with_legacy_rsa_host_key(legacy_rsa))));
    }
    let cred_store = shellumi_core::default_credential_store();
    let resolved = resolve_protocol_auth(store, host, cred_store.as_ref()).await?;
    let group = resolved.group;
    let mut identity = resolved.identity;
    fn absolute(path: &str) -> Result<String, String> {
        if path.trim().is_empty() || path.chars().any(char::is_control) {
            return Err("Invalid identity file path.".into());
        }
        let path = if let Some(rest) = path.strip_prefix("~/") {
            std::env::var_os("HOME")
                .or_else(|| std::env::var_os("USERPROFILE"))
                .map(PathBuf::from)
                .ok_or("Cannot expand identity path without a home directory.")?
                .join(rest)
        } else {
            PathBuf::from(path)
        };
        let path = if path.is_absolute() {
            path
        } else {
            std::env::current_dir()
                .map_err(|e| e.to_string())?
                .join(path)
        };
        path.into_os_string()
            .into_string()
            .map_err(|_| "Identity path is not valid UTF-8.".into())
    }
    if let Some(identity) = &mut identity {
        if identity
            .password_secret_ref
            .as_deref()
            .is_some_and(|reference| reference != crate::VAULT_IDENTITY_PASSWORD_MARKER)
        {
            tracing::debug!("Ignoring a retired device-stored SSH password");
            identity.password_secret_ref = None;
        }
        if let Some(path) = &identity.key_path {
            identity.key_path = Some(absolute(path)?);
        }
        if let Some(path) = &identity.certificate_path {
            identity.certificate_path = Some(absolute(path)?);
        }
        match &mut identity.auth_method {
            shellumi_core::AuthMethod::PublicKey { key_name }
                if identity.key_path.is_none()
                    && (key_name.contains('/') || key_name.contains('\\')) =>
            {
                identity.key_path = Some(absolute(key_name)?);
            }
            shellumi_core::AuthMethod::Certificate {
                cert_path,
                key_path,
            } => {
                *cert_path = absolute(cert_path)?;
                if let Some(path) = key_path {
                    *path = absolute(path)?;
                }
            }
            _ => {}
        }
    }
    let username =
        if uses_explicit_inherited_vault_password(host, &resolved.source, identity.as_ref()) {
            None
        } else {
            Some(host.destination.username())
        };
    let destination = shellumi_core::resolve_effective_destination_with_identity(
        host.destination.host(),
        username,
        Some(host.destination.port().get()),
        group.as_ref(),
        identity.as_ref(),
    )
    .map_err(|e| {
        if matches!(resolved.source, ResolvedAuthSource::AskOnConnect)
            && host.destination.username() == shellumi_core::group::INHERITED_USERNAME
        {
            "No group identity supplied a username. Enter a username in Host Settings and reconnect to sign in.".into()
        } else {
            e.to_string()
        }
    })?;
    if let Some(identity) = identity.as_ref().filter(|identity| {
        identity.password_secret_ref.as_deref() == Some(crate::VAULT_IDENTITY_PASSWORD_MARKER)
    }) {
        if !matches!(
            resolved.source,
            ResolvedAuthSource::SavedIdentity(_) | ResolvedAuthSource::InheritedGroup(_)
        ) {
            return Err("This password requires a saved identity in the active vault.".into());
        }
        if destination.username() != identity.username {
            return Err(
                "The effective SSH username must match the saved vault password identity.".into(),
            );
        }
        let password = store
            .resolve_active_identity_password(identity.id, &identity.username, key)
            .await
            .map_err(|error| error.to_string())?;
        return shellumi_core::connection::ConnectionPlan::new_vault_password(
            destination,
            host.jump_host.as_deref(),
            password,
        )
        .map(|plan| SavedSshLaunch::Standard(Box::new(plan.with_legacy_rsa_host_key(legacy_rsa))));
    }
    if let Some(identity) = identity
        .as_ref()
        .filter(|value| crate::portable_ssh_keys::is_portable_ssh_method(&value.auth_method))
    {
        let Some(key) = key.filter(|_| interactive) else {
            tracing::debug!("Imported SSH key is unavailable for this connection mode");
            return Err(IMPORTED_SSH_UNSUPPORTED.into());
        };
        if !host.is_ssh()
            || host
                .jump_host
                .as_ref()
                .is_some_and(|jump| !jump.trim().is_empty())
        {
            tracing::debug!("Imported SSH key is unavailable for an indirect connection");
            return Err(
                "Imported SSH keys require a direct SSH connection without a jump host.".into(),
            );
        }
        let armored = store
            .read_encrypted_ssh_identity(key, identity.id)
            .await
            .map_err(|_| "The vault could not authenticate the imported SSH key.".to_string())?;
        return Ok(SavedSshLaunch::Imported(Box::new(ImportedSavedSsh {
            destination,
            identity: identity.clone(),
            legacy_rsa,
            armored,
        })));
    }
    shellumi_core::connection::ConnectionPlan::new(
        destination,
        identity.as_ref(),
        host.jump_host.as_deref(),
    )
    .map(|plan| SavedSshLaunch::Standard(Box::new(plan.with_legacy_rsa_host_key(legacy_rsa))))
}

#[cfg(test)]
mod connection_tests {
    use super::*;
    use shellumi_core::{AuthMethod, HostGroup, NewIdentity, SshDestination};

    #[tokio::test]
    async fn direct_ssh_and_inherited_password_resolve_without_a_keychain_reference() {
        use shellumi_core::{
            EphemeralCredentialStore, SecretString, VaultCredentialStore, VaultKey,
        };
        let tmp = tempfile::tempdir().unwrap();
        let path = tmp.path().join("ssh-passwords.db");
        let path = path.to_str().unwrap();
        let key = VaultKey::generate().unwrap();
        let password = SecretString::new("synthetic-ssh-vault-password".into());
        let target = SshDestination::new("device.invalid", "operator", 22).unwrap();
        let mut store = HostStore::open_with_key(path, Some(&key)).await.unwrap();
        let backend = EphemeralCredentialStore::new();
        let direct_ref = VaultCredentialStore::new(&backend, store.vault_id())
            .store_unique("host-password", password.expose_secret())
            .unwrap();
        let cfg = serde_json::json!({ "host_secret_ref": direct_ref }).to_string();
        let direct_id = store
            .add_full(
                "direct",
                &target,
                None,
                &[],
                None,
                None,
                "ssh",
                Some(&cfg),
                None,
            )
            .await
            .unwrap();
        let legacy = store.get_host(direct_id).await.unwrap().unwrap();
        let plan = resolve_ssh_for_saved_host(&store, &legacy, Some(&key))
            .await
            .unwrap();
        assert!(plan.password_ref.is_none());
        assert!(!plan.uses_vault_password());
        let missing_backend = EphemeralCredentialStore::new();
        assert!(store
            .migrate_legacy_direct_host_password(direct_id, &key, &missing_backend)
            .await
            .is_err());
        assert_eq!(
            store
                .get_host(direct_id)
                .await
                .unwrap()
                .unwrap()
                .protocol_config
                .as_deref(),
            Some(cfg.as_str())
        );
        assert!(store
            .migrate_legacy_direct_host_password(direct_id, &key, &backend)
            .await
            .unwrap());
        assert!(store.is_credential_ref_in_use(&direct_ref).await.unwrap());
        assert!(store
            .migrate_legacy_direct_host_password(direct_id, &key, &missing_backend)
            .await
            .unwrap());
        let mut ident =
            NewIdentity::new("Inherited fixture", "operator", AuthMethod::Password).unwrap();
        ident.password_secret_ref = Some(
            VaultCredentialStore::new(&backend, store.vault_id())
                .store_unique("password", password.expose_secret())
                .unwrap(),
        );
        let id = store.create_identity(&ident).await.unwrap();
        assert!(store
            .stage_legacy_identity_password(id, &key, &backend)
            .await
            .unwrap());
        assert!(store
            .activate_staged_identity_password(id, &key)
            .await
            .unwrap());
        store
            .add_group(
                &HostGroup::new("Fleet", None, None, &[])
                    .unwrap()
                    .with_identity_id(Some(id)),
            )
            .await
            .unwrap();
        for (name, parent) in [("Site", "Fleet"), ("Rack", "Site")] {
            store
                .add_group(
                    &HostGroup::new(name, None, None, &[])
                        .unwrap()
                        .with_parent_group(Some(parent.into())),
                )
                .await
                .unwrap();
        }
        let original = SshDestination::new("device.invalid", "old-host-account", 22).unwrap();
        let inherited_id = store
            .add_full(
                "inherited",
                &original,
                Some("Rack"),
                &[],
                None,
                None,
                "ssh",
                Some(r#"{"auth_mode":"inherit_group","local_credentials_required":true}"#),
                None,
            )
            .await
            .unwrap();
        for id in [direct_id, inherited_id] {
            let host = store.get_host(id).await.unwrap().unwrap();
            assert!(resolve_ssh_for_saved_host(&store, &host, None)
                .await
                .is_err());
            let plan = resolve_ssh_for_saved_host(&store, &host, Some(&key))
                .await
                .unwrap();
            assert!(plan.uses_vault_password());
            assert!(plan.password_ref.is_none());
            assert_eq!(plan.destination, target);
            assert!(plan
                .ssh_arguments
                .iter()
                .any(|arg| arg == "StrictHostKeyChecking=yes"));
            assert!(!format!("{plan:?}").contains(password.expose_secret()));
        }

        let nearest = store
            .create_identity(&NewIdentity::new("Site SSH", "site-user", AuthMethod::Agent).unwrap())
            .await
            .unwrap();
        store
            .update_group(
                &HostGroup::new("Site", None, None, &[])
                    .unwrap()
                    .with_parent_group(Some("Fleet".into()))
                    .with_identity_id(Some(nearest)),
            )
            .await
            .unwrap();
        let inherited = store.get_host(inherited_id).await.unwrap().unwrap();
        let resolved = resolve_protocol_auth(&store, &inherited, &backend)
            .await
            .unwrap();
        assert_eq!(resolved.source, ResolvedAuthSource::InheritedGroup(nearest));

        let mut root = store.get_group("Fleet").await.unwrap().unwrap();
        root.windows_identity_id = Some(id);
        store.update_group(&root).await.unwrap();
        let rdp_id = store
            .add_full(
                "inherited-rdp",
                &SshDestination::new("device.invalid", "old-host-account", 3389).unwrap(),
                Some("Rack"),
                &[],
                None,
                None,
                "rdp",
                Some(r#"{"auth_mode":"inherit_group"}"#),
                None,
            )
            .await
            .unwrap();
        let (user, secret, source) =
            resolve_remote_desktop_auth_with_key(path, rdp_id, None, Some(&key))
                .await
                .unwrap();
        assert_eq!(source, ResolvedAuthSource::InheritedGroup(id));
        assert_eq!(user.as_deref(), Some("operator"));
        assert_eq!(secret.as_deref(), Some(password.expose_secret()));

        root.identity_id = None;
        root.windows_identity_id = None;
        store
            .save_group_with_links(Some("Fleet"), &root)
            .await
            .unwrap();
        let mut site = store.get_group("Site").await.unwrap().unwrap();
        site.identity_id = None;
        store.update_group(&site).await.unwrap();
        let resolved = resolve_protocol_auth(&store, &inherited, &backend)
            .await
            .unwrap();
        assert_eq!(resolved.source, ResolvedAuthSource::AskOnConnect);
        let plan = resolve_ssh_for_saved_host(&store, &inherited, Some(&key))
            .await
            .unwrap();
        assert_eq!(plan.destination, original);
        assert!(!plan.uses_vault_password());
        let (_, secret, source) =
            resolve_remote_desktop_auth_with_key(path, rdp_id, None, Some(&key))
                .await
                .unwrap();
        assert_eq!(source, ResolvedAuthSource::AskOnConnect);
        assert!(secret.is_none());
    }

    #[tokio::test]
    async fn connection_resolution_reopens_database_and_applies_host_over_group_identity() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("connections.db");
        let path = path.to_str().unwrap();
        let mut store = HostStore::open(path).await.unwrap();
        let group_identity = store
            .create_identity(&NewIdentity::new("Group", "group-user", AuthMethod::Agent).unwrap())
            .await
            .unwrap();
        let mut identity = NewIdentity::new(
            "Host",
            "host-user",
            AuthMethod::PublicKey {
                key_name: "description".into(),
            },
        )
        .unwrap();
        identity.key_path = Some("keys/private key".into());
        identity.passphrase_secret_ref = Some("env://SHELLUMI_TEST_PASSPHRASE".into());
        let host_identity = store.create_identity(&identity).await.unwrap();
        store
            .add_group(
                &HostGroup::new("Fleet", None, None, &[])
                    .unwrap()
                    .with_identity_id(Some(group_identity)),
            )
            .await
            .unwrap();
        let dest = SshDestination::new("2001:db8::1", "original", 2200).unwrap();
        let inherited = store
            .add_full(
                "Inherited",
                &dest,
                Some("Fleet"),
                &[],
                Some("bastion.test"),
                None,
                "ssh",
                None,
                None,
            )
            .await
            .unwrap();
        let explicit = store
            .add_full(
                "Explicit",
                &dest,
                Some("Fleet"),
                &[],
                None,
                None,
                "ssh",
                None,
                Some(host_identity),
            )
            .await
            .unwrap();
        let cached_host = store.get_host(explicit).await.unwrap().unwrap();
        let open_vault_plan = resolve_ssh_for_saved_host(&store, &cached_host, None)
            .await
            .unwrap();
        drop(store);
        let inherited_plan = resolve_connection(path, inherited).await.unwrap();
        assert_eq!(inherited_plan.destination.username(), "group-user");
        assert!(inherited_plan
            .ssh_arguments
            .contains(&"bastion.test".into()));
        assert!(inherited_plan
            .sftp_arguments
            .contains(&"group-user@[2001:db8::1]".into()));
        let plan = resolve_connection(path, explicit).await.unwrap();
        assert_eq!(open_vault_plan, plan);
        assert_eq!(plan.destination.username(), "host-user");
        assert_eq!(plan.destination.port().get(), 2200);
        assert!(Path::new(plan.identity_file.as_ref().unwrap()).is_absolute());
        assert!(plan
            .identity_file
            .as_ref()
            .unwrap()
            .ends_with("keys/private key"));
        assert!(plan.uses_askpass());
        assert!(plan
            .ssh_arguments
            .contains(&"StrictHostKeyChecking=yes".into()));
        assert!(!plan.ssh_arguments.iter().any(|arg| arg.contains("env://")));
        // Refresh returns identities, so changes made by the CLI can be selected without restart.
        assert_eq!(
            execute(path, Command::Refresh)
                .await
                .unwrap()
                .identities
                .len(),
            2
        );
    }

    #[tokio::test]
    async fn missing_hosts_and_invalid_bindings_are_rejected_and_defaults_remain_available() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("connections.db");
        let path = path.to_str().unwrap();
        let mut store = HostStore::open(path).await.unwrap();
        let dest = SshDestination::new("example.test", "user", 22).unwrap();
        let normal = store
            .add_full("Default", &dest, None, &[], None, None, "ssh", None, None)
            .await
            .unwrap();
        let broken = store
            .add_full(
                "Missing",
                &dest,
                None,
                &[],
                None,
                None,
                "ssh",
                None,
                Some(999),
            )
            .await;
        assert!(
            broken.is_err(),
            "Foreign keys must reject a nonexistent identity binding"
        );
        let telnet = store
            .add_full("Telnet", &dest, None, &[], None, None, "telnet", None, None)
            .await
            .unwrap();
        drop(store);
        assert!(resolve_connection(path, -1).await.is_err());
        assert!(resolve_connection(path, telnet)
            .await
            .unwrap_err()
            .contains("does not use SSH authentication"));
        let plan = resolve_connection(path, normal).await.unwrap();
        assert_eq!(plan.ssh_arguments, dest.openssh_arguments());
        assert!(!plan.uses_askpass());
    }

    #[tokio::test]
    async fn resolves_host_specific_credentials_mosh_and_explicit_ask_without_group_fallback() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("host_auth.db");
        let path_str = path.to_str().unwrap();
        let mut store = HostStore::open(path_str).await.unwrap();
        let vid = shellumi_core::VaultId::new(crate::LEGACY_LOCAL_VAULT_ID).unwrap();
        store.set_vault_id(vid.clone());

        let cred_store = shellumi_core::EphemeralCredentialStore::new();
        let vault_store = shellumi_core::VaultCredentialStore::new(&cred_store, &vid);
        let group_pw_ref = vault_store
            .store_unique("identity-password", "group-pw")
            .unwrap();
        let group_ident_id = store
            .create_identity(&NewIdentity {
                name: "Group Ident".into(),
                username: "groupuser".into(),
                auth_method: AuthMethod::Password,
                password_secret_ref: Some(group_pw_ref),
                key_path: None,
                passphrase_secret_ref: None,
                certificate_path: None,
                tags: vec![],
                comment: None,
            })
            .await
            .unwrap();
        store
            .add_group(&HostGroup {
                name: "Prod".into(),
                default_username: Some("groupuser".into()),
                default_port: Some(std::num::NonZeroU16::new(22).unwrap()),
                identity_id: Some(group_ident_id),
                parent_group: None,
                windows_identity_id: None,
                tags: vec![],
            })
            .await
            .unwrap();

        let dest = SshDestination::new("app.example.test", "deploy", 2222).unwrap();

        // 1. Explicit Ask on Connect must NOT inherit group identity
        let ask_host_id = store
            .add_full(
                "AskHost",
                &dest,
                Some("Prod"),
                &[],
                None,
                None,
                "ssh",
                Some(r#"{"auth_mode":"ask"}"#),
                None,
            )
            .await
            .unwrap();
        let ask_host = store.get_host(ask_host_id).await.unwrap().unwrap();
        let ask_resolved = resolve_protocol_auth(&store, &ask_host, &cred_store)
            .await
            .unwrap();
        assert_eq!(ask_resolved.source, ResolvedAuthSource::AskOnConnect);
        assert!(ask_resolved.identity.is_none());

        // 2. Host-specific SSH key + passphrase in protocol_config
        let key_file = dir.path().join("id with spaces");
        std::fs::write(&key_file, "dummy").unwrap();
        let pass_ref = vault_store.store_unique("host-passphrase", "kpw").unwrap();
        let host_cfg = serde_json::json!({
            "host_key_path": key_file.to_str().unwrap(),
            "host_passphrase_ref": pass_ref,
        })
        .to_string();
        let mosh_host_id = store
            .add_full(
                "MoshHost",
                &dest,
                None,
                &[],
                None,
                None,
                "mosh",
                Some(&host_cfg),
                None,
            )
            .await
            .unwrap();
        let mosh_host = store.get_host(mosh_host_id).await.unwrap().unwrap();
        let mosh_resolved = resolve_protocol_auth(&store, &mosh_host, &cred_store)
            .await
            .unwrap();
        assert_eq!(mosh_resolved.source, ResolvedAuthSource::HostSpecific);
        let mosh_ident = mosh_resolved.identity.unwrap();
        assert_eq!(mosh_ident.key_path.as_deref(), key_file.to_str());
        assert_eq!(mosh_ident.passphrase_secret_ref, Some(pass_ref));

        // 3. Cross-vault host_secret_ref must be rejected
        let other_vid = shellumi_core::VaultId::new("other-vault").unwrap();
        let other_store = shellumi_core::VaultCredentialStore::new(&cred_store, &other_vid);
        let foreign_ref = other_store.store_unique("host-password", "x").unwrap();
        let bad_cfg = serde_json::json!({ "host_secret_ref": foreign_ref }).to_string();
        let bad_host_id = store
            .add_full(
                "ForeignRefHost",
                &dest,
                None,
                &[],
                None,
                None,
                "ssh",
                Some(&bad_cfg),
                None,
            )
            .await
            .unwrap();
        let bad_host = store.get_host(bad_host_id).await.unwrap().unwrap();
        assert!(resolve_protocol_auth(&store, &bad_host, &cred_store)
            .await
            .is_err());

        // 4. RDP group identity inheritance + explicit Ask/NoAuth blocking fallback
        let rdp_group_pass_ref = vault_store
            .store_unique("identity-password", "rdp-secret")
            .unwrap();
        let rdp_ident_id = store
            .create_identity(&shellumi_core::NewIdentity {
                name: "RDP Corp".into(),
                username: "corpuser".into(),
                auth_method: shellumi_core::AuthMethod::Password,
                password_secret_ref: Some(rdp_group_pass_ref),
                key_path: None,
                passphrase_secret_ref: None,
                certificate_path: None,
                tags: Vec::new(),
                comment: None,
            })
            .await
            .unwrap();
        store
            .add_group(&shellumi_core::HostGroup {
                name: "WindowsFleet".into(),
                default_username: Some("corpuser".into()),
                default_port: Some(std::num::NonZeroU16::new(3389).unwrap()),
                identity_id: None,
                parent_group: None,
                windows_identity_id: Some(rdp_ident_id),
                tags: Vec::new(),
            })
            .await
            .unwrap();
        let nested_windows_group = shellumi_core::HostGroup::new("WindowsSites", None, None, &[])
            .unwrap()
            .with_parent_group(Some("WindowsFleet".into()));
        store.add_group(&nested_windows_group).await.unwrap();
        let rdp_dest =
            SshDestination::new("10.0.0.88", shellumi_core::group::INHERITED_USERNAME, 3389)
                .unwrap();
        let rdp_inherited_id = store
            .add_full(
                "RDP Inherited",
                &rdp_dest,
                Some("WindowsSites"),
                &[],
                None,
                None,
                "rdp",
                None,
                None,
            )
            .await
            .unwrap();
        let rdp_inherited = store.get_host(rdp_inherited_id).await.unwrap().unwrap();
        let rdp_resolved = resolve_protocol_auth(&store, &rdp_inherited, &cred_store)
            .await
            .unwrap();
        assert_eq!(
            rdp_resolved.source,
            ResolvedAuthSource::InheritedGroup(rdp_ident_id)
        );
        let rdp_ident = rdp_resolved.identity.unwrap();
        assert_eq!(rdp_ident.username, "corpuser");
        let rdp_pwd = vault_store
            .resolve(rdp_ident.password_secret_ref.as_deref().unwrap())
            .unwrap()
            .unwrap();
        assert_eq!(rdp_pwd.expose_secret(), "rdp-secret");

        // Explicit Ask on Connect blocks group fallback for RDP
        let rdp_ask_id = store
            .add_full(
                "RDP Ask",
                &rdp_dest,
                Some("WindowsFleet"),
                &[],
                None,
                None,
                "rdp",
                Some(r#"{"auth_mode":"ask"}"#),
                None,
            )
            .await
            .unwrap();
        let rdp_ask = store.get_host(rdp_ask_id).await.unwrap().unwrap();
        let rdp_ask_resolved = resolve_protocol_auth(&store, &rdp_ask, &cred_store)
            .await
            .unwrap();
        assert_eq!(rdp_ask_resolved.source, ResolvedAuthSource::AskOnConnect);
        assert!(rdp_ask_resolved.identity.is_none());
    }
}

#[cfg(test)]
mod settings_rebuild_tests {
    use super::*;

    #[test]
    fn legacy_preferences_default_new_fields_and_preserve_values() {
        let prefs: Preferences =
            serde_json::from_str(r#"{"terminal_font_size":18,"show_hidden_files":true}"#)
                .expect("legacy preferences");
        assert_eq!(prefs.terminal_font, TerminalFont::JetBrainsMono);
        assert_eq!(prefs.terminal_theme, TerminalTheme::Shellumi);
        assert!(prefs.startup_overview);
        assert_eq!(prefs.terminal_line_height_percent, 150);
        assert_eq!(prefs.terminal_font_size, 18);
        assert!(prefs.show_hidden_files);
        assert!(prefs.validate().is_ok());
    }

    #[test]
    fn terminal_settings_round_trip_and_scoped_reset() {
        let dir = tempfile::tempdir().expect("temp dir");
        let db = dir.path().join("vault.db");
        let mut prefs = Preferences {
            terminal_font: TerminalFont::Hack,
            terminal_line_height_percent: 175,
            show_hidden_files: true,
            record_input_enabled: true,
            ..Preferences::default()
        };
        prefs.save(&db).expect("save");
        assert_eq!(Preferences::load(&db).expect("load"), prefs);
        assert!(prefs.reset_category("Terminal"));
        assert_eq!(prefs.terminal_font, TerminalFont::JetBrainsMono);
        assert_eq!(prefs.terminal_line_height_percent, 150);
        assert!(prefs.show_hidden_files);
        assert!(prefs.record_input_enabled);
        prefs.terminal_line_height_percent = 201;
        assert!(prefs.validate().is_err());
    }
}

#[cfg(test)]
mod interface_motion_tests {
    use super::Preferences;

    #[test]
    fn interface_motion_defaults_on_and_off_survives_reload() {
        let defaults: Preferences = serde_json::from_str("{}").unwrap();
        assert!(defaults.animations_enabled);
        let saved: Preferences = serde_json::from_str(r#"{"animations_enabled":false}"#).unwrap();
        assert!(!saved.animations_enabled);
        let mut reopened: Preferences =
            serde_json::from_slice(&serde_json::to_vec(&saved).unwrap()).unwrap();
        assert!(!reopened.animations_enabled);
        assert!(reopened.reset_category("Appearance"));
        assert!(reopened.animations_enabled);
    }
}

#[cfg(test)]
mod resource_opacity_tests {
    use super::Preferences;

    #[test]
    fn monitor_opacity_defaults_for_older_settings_and_validates() {
        let mut prefs: Preferences =
            serde_json::from_str(r#"{"terminal_resources_enabled":true}"#).unwrap();
        assert_eq!(prefs.terminal_resources_opacity_percent, 65);
        assert!(prefs.terminal_resources_enabled);
        for opacity in [0, 75, 100] {
            prefs.terminal_resources_opacity_percent = opacity;
            assert!(prefs.validate().is_ok());
            let json = serde_json::to_string(&prefs).unwrap();
            let restored: Preferences = serde_json::from_str(&json).unwrap();
            assert_eq!(restored.terminal_resources_opacity_percent, opacity);
        }
        prefs.terminal_resources_opacity_percent = 101;
        assert!(prefs.validate().is_err());
        assert!(prefs.reset_category("Monitoring"));
        assert_eq!(prefs.terminal_resources_opacity_percent, 65);
    }
}
