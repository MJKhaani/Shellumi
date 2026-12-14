//! Desktop pages and editors; persistence is delegated to shellumi-storage.
use super::*;
use shellumi_storage::desktop::{Command, Preferences, TerminalFont, TerminalTheme};
use shellumi_ui::components::inventory_toolbar::{action_group, inventory_toolbar};

mod backup;
mod files;
pub(crate) mod host_open_history;
mod overview;
mod public_inventory;
mod session_logs;
mod sessions;
mod settings;
mod settings_drive;
mod snippets;
#[cfg(feature = "monitoring-acceptance")]
pub(crate) use snippets::verify_snippet_card_labels;
mod whats_new;
mod workspaces;

pub(super) struct DesktopUi {
    pub local_entries: Vec<FileEntry>,
    pub file_path: Entity<TextInput>,
    pub groups: Vec<shellumi_core::HostGroup>,
    pub host_open_history: host_open_history::HostOpenHistory,
    pub preferences: Preferences,
    pub(crate) key_review: crate::ssh_key_review::KeyReview,
    pub public_records: Vec<shellumi_storage::desktop::PublicSshRecord>,
    pub public_selected: usize,
    public_inventory_ready: Option<bool>,
    fido_enrollment_scope: Option<(String, u64)>,
    pub keychain_list: bool,
    pub known_hosts_list: bool,
    pub workspaces_list: bool,
    pub snippets_list: bool,
    pub tunnels_list: bool,
    pub recordings_list: bool,
    pub recording_search: Entity<TextInput>,
    pub keychain_descending: bool,
    pub known_hosts_descending: bool,
    pub inventory_search: Entity<TextInput>,
    pub busy: bool,
    pub message: Option<String>,
    pub notice_observed: Option<String>,
    pub notice_generation: u64,
    pub notice_exiting: Option<String>,
    pub selected_snippet: Option<i64>,
    pub snippet_package: Option<String>,
    pub(crate) package_editor: Option<crate::ui::inspector::snippet_package::PackageEditor>,
    pub starter_snippets_import_generation: Option<u64>,
    pub search: Entity<TextInput>,
    pub editor: Option<Editor>,
    pub confirm: Option<(String, Command)>,
    pub settings_section: &'static str,
    pub settings_search: Entity<TextInput>,
    pub settings_font_menu: bool,
    pub settings_theme_menu: bool,
    pub settings_scheme_menu: bool,
    pub settings_log_level_menu: bool,
    pub settings_shell_menu: bool,
    pub about_license_index: usize,
    pub about_license_menu: bool,
    #[cfg(feature = "monitoring-acceptance")]
    pub(crate) about_license_layout: gpui::ScrollHandle,
    #[cfg(feature = "monitoring-acceptance")]
    pub(crate) shell_completion_layout: gpui::ScrollHandle,
    pub(crate) whats_new_existing_install: Option<bool>,
    whats_new_return_page: &'static str,
    pub drive_client_id: Entity<TextInput>,
    pub drive_client_secret: Entity<TextInput>,
    pub drive_advanced: bool,
    drive_interval_focus: [gpui::FocusHandle; 4],
    pub drive_backup_password: Entity<TextInput>,
    pub drive_backup_busy: bool,
    pub drive_backup_code: Option<String>,
    pub drive_connecting: bool,
    pub drive_notice: Option<(bool, String)>,
    pub update_checking: bool,
    pub update_result: Option<Result<Option<shellumi_core::update::AvailableUpdate>, String>>,
    pub update_downloading: bool,
    pub update_staged: Option<Result<std::path::PathBuf, String>>,
    pub update_opening: bool,
    #[cfg(target_os = "windows")]
    pub update_install_scheduled: bool,
}
pub(super) struct Editor {
    pub kind: EditorKind,
    pub id: Option<i64>,
    pub name: Entity<TextInput>,
    pub description: Entity<TextInput>,
    pub tags: Entity<TextInput>,
    pub lines: Vec<Entity<TextInput>>,
    pub layout: &'static str,
    pub host_ids: Vec<i64>,
    pub local_shell: bool,
    pub identity_id: Option<i64>,
}
#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) enum EditorKind {
    Snippet,
    Workspace,
    Import,
    ImportHosts,
    Group,
    ExportBackup,
    RestoreBackup,
}
impl DesktopUi {
    pub fn new(cx: &mut Context<Shellumi>) -> Self {
        let search = cx.new(|cx| TextInput::new(cx, "", "Search snippets…"));
        cx.observe(&search, |_, _, cx| cx.notify()).detach();
        let recording_search = cx.new(|cx| TextInput::new(cx, "", "Filter recordings…"));
        cx.observe(&recording_search, |_, _, cx| cx.notify())
            .detach();
        let inventory_search = cx.new(|cx| TextInput::new(cx, "", "Filter inventory…"));
        cx.observe(&inventory_search, |_, _, cx| cx.notify())
            .detach();
        let settings_search = cx.new(|cx| TextInput::new(cx, "", "Search settings…"));
        cx.observe(&settings_search, |_, _, cx| cx.notify())
            .detach();
        Self {
            local_entries: Vec::new(),
            file_path: cx.new(|cx| {
                TextInput::new(
                    cx,
                    &std::env::var("HOME")
                        .or_else(|_| std::env::var("USERPROFILE"))
                        .unwrap_or_else(|_| "/".into()),
                    "Local directory",
                )
            }),
            groups: Vec::new(),
            host_open_history: Default::default(),
            preferences: Preferences::default(),
            public_records: Vec::new(),
            key_review: Default::default(),
            public_selected: 0,
            public_inventory_ready: None,
            fido_enrollment_scope: None,
            keychain_list: false,
            known_hosts_list: false,
            workspaces_list: false,
            snippets_list: false,
            tunnels_list: false,
            recordings_list: false,
            recording_search,
            keychain_descending: false,
            known_hosts_descending: false,
            inventory_search,
            busy: false,
            message: None,
            notice_observed: None,
            notice_generation: 0,
            notice_exiting: None,
            selected_snippet: None,
            snippet_package: None,
            package_editor: None,
            starter_snippets_import_generation: None,
            search,
            editor: None,
            confirm: None,
            settings_section: "General",
            settings_search,
            settings_font_menu: false,
            settings_theme_menu: false,
            settings_scheme_menu: false,
            settings_log_level_menu: false,
            settings_shell_menu: false,
            about_license_index: 0,
            about_license_menu: false,
            #[cfg(feature = "monitoring-acceptance")]
            about_license_layout: gpui::ScrollHandle::new(),
            #[cfg(feature = "monitoring-acceptance")]
            shell_completion_layout: gpui::ScrollHandle::new(),
            whats_new_existing_install: None,
            whats_new_return_page: "About",
            drive_client_id: cx.new(|cx| TextInput::new(cx, "", "Google Desktop OAuth client ID")),
            drive_client_secret: cx.new(|cx| TextInput::new(cx, "", "Client secret").masked()),
            drive_advanced: false,
            drive_interval_focus: std::array::from_fn(|_| cx.focus_handle().tab_stop(true)),
            drive_backup_password: cx
                .new(|cx| TextInput::new(cx, "", "New backup password").masked()),
            drive_backup_busy: false,
            drive_backup_code: None,
            drive_connecting: false,
            drive_notice: None,
            update_checking: false,
            update_result: None,
            update_downloading: false,
            update_staged: None,
            update_opening: false,
            #[cfg(target_os = "windows")]
            update_install_scheduled: false,
        }
    }
}
fn panel() -> gpui::Div {
    div()
        .rounded(px(MacTheme::PANEL_RADIUS))
        .border_1()
        .border_color(rgb(MacTheme::SEPARATOR))
        .bg(rgb(MacTheme::SURFACE))
        .p_4()
}
fn muted(text: impl Into<gpui::SharedString>) -> gpui::Div {
    div()
        .text_sm()
        .text_color(rgb(MacTheme::TEXT_SECONDARY))
        .child(text.into())
}
fn heading(text: impl Into<gpui::SharedString>) -> gpui::Div {
    div()
        .font_weight(FontWeight::SEMIBOLD)
        .text_color(rgb(MacTheme::TEXT_PRIMARY))
        .child(text.into())
}
fn button(
    id: impl Into<gpui::ElementId>,
    text: impl Into<gpui::SharedString>,
) -> gpui::Stateful<gpui::Div> {
    shellumi_ui::components::button::AppButton::new(
        id,
        text,
        shellumi_ui::components::button::ButtonVariant::Secondary,
    )
    .justify_start()
}

pub(crate) fn button_icon(
    id: impl Into<gpui::ElementId>,
    icon_name: &str,
    text: impl Into<gpui::SharedString>,
) -> gpui::Stateful<gpui::Div> {
    use shellumi_ui::components::button::{AppButton, ButtonSize, ButtonVariant};
    AppButton::control(id, ButtonVariant::Secondary, ButtonSize::Md, false)
        .child(crate::ui::icon::render_icon(icon_name, false, 20.0))
        .child(text.into())
}

fn icon_button(id: &'static str, icon: &str, hint: &'static str) -> gpui::Stateful<gpui::Div> {
    use shellumi_ui::components::button::{ButtonVariant, IconButton};
    IconButton::styled(
        id,
        crate::ui::icon::render_icon(icon, false, 22.0),
        hint,
        ButtonVariant::Secondary,
        false,
    )
}

fn primary(
    id: impl Into<gpui::ElementId>,
    text: impl Into<gpui::SharedString>,
) -> gpui::Stateful<gpui::Div> {
    shellumi_ui::components::button::AppButton::new(
        id,
        text,
        shellumi_ui::components::button::ButtonVariant::Primary,
    )
    .justify_start()
}
fn inventory_view_toggle(
    id: &'static str,
    list_mode: bool,
    section: crate::app_appearance::InventorySection,
    cx: &mut Context<Shellumi>,
) -> gpui::Stateful<gpui::Div> {
    let (icon, tooltip) = if list_mode {
        ("list_view", "List view (switch to grid)")
    } else {
        ("grid_view", "Grid view (switch to list)")
    };
    icon_button(id, icon, tooltip).on_click(cx.listener(move |app, _, _, cx| {
        app.set_inventory_list(section, !list_mode, cx);
    }))
}

fn empty(title: &str, text: &str) -> gpui::Div {
    panel()
        .flex_1()
        .flex()
        .flex_col()
        .gap_3()
        .p_6()
        .child(heading(title.to_owned()))
        .child(muted(text.to_owned()))
}

impl Shellumi {
    /// Deliver through the OS backend; never substitute an in-app toast for a native test.
    pub(crate) fn send_native_notification(
        &mut self,
        title: String,
        body: String,
        test: bool,
        cx: &mut Context<Self>,
    ) {
        let task = cx.background_executor().spawn(async move {
            #[cfg(target_os = "macos")]
            {
                static APPLICATION: std::sync::OnceLock<Result<(), String>> =
                    std::sync::OnceLock::new();
                APPLICATION
                    .get_or_init(|| {
                        notify_rust::set_application("org.shellumi.app")
                            .map_err(|error| error.to_string())
                    })
                    .clone()?;
            }
            let mut notification = notify_rust::Notification::new();
            notification.appname("Shellumi").summary(&title).body(&body);
            notification
                .show()
                .map(|_| ())
                .map_err(|error| error.to_string())
        });
        cx.spawn(async move |app, cx| {
            let result = task.await;
            let _ = app.update(cx, |app, cx| {
                match result {
                    Ok(()) if test => app.desktop.message = Some("Test notification submitted to the operating system. Check Notification Center.".into()),
                    Ok(()) => tracing::info!("Native update notification submitted"),
                    Err(error) => {
                        tracing::warn!(%error, "Native notification delivery failed");
                        app.desktop.message = Some(format!("Native notification failed: {error}"));
                    }
                }
                cx.notify();
            });
        }).detach();
    }

    pub(crate) fn check_application_update(&mut self, cx: &mut Context<Self>) {
        self.check_application_update_impl(false, cx);
    }

    fn check_application_update_impl(&mut self, startup: bool, cx: &mut Context<Self>) {
        if self.desktop.update_checking
            || self.desktop.update_downloading
            || self.desktop.update_opening
        {
            return;
        }
        self.desktop.update_checking = true;
        self.desktop.update_result = None;
        self.desktop.update_staged = None;
        let channel = self.desktop.preferences.update_channel;
        cx.notify();
        let task = cx.background_executor().spawn(async move {
            shellumi_core::update::check_release_on_channel(
                &shellumi_core::SystemHttpTransport::default(),
                env!("CARGO_PKG_VERSION"),
                channel,
            )
        });
        cx.spawn(async move |app, cx| {
            let result = task.await;
            let _ = app.update(cx, |app, cx| {
                app.desktop.update_checking = false;
                if app.desktop.preferences.update_channel == channel {
                    if startup {
                        if let Ok(Some(update)) = &result {
                            app.send_native_notification(
                                "Shellumi update available".into(),
                                format!(
                                    "Version {} is available. Open Settings → Updates.",
                                    update.version
                                ),
                                false,
                                cx,
                            );
                        }
                    }
                    app.desktop.update_result = Some(result);
                }
                cx.notify();
            });
        })
        .detach();
    }

    pub(crate) fn check_application_update_at_startup(&mut self, cx: &mut Context<Self>) {
        static CHECKED: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);
        if self.desktop.preferences.automatic_update_check
            && !CHECKED.swap(true, std::sync::atomic::Ordering::AcqRel)
        {
            self.check_application_update_impl(true, cx);
        }
    }

    pub(super) fn open_verified_update_folder(&mut self, cx: &mut Context<Self>) {
        if self.desktop.update_opening
            || self.desktop.update_downloading
            || self.desktop.update_checking
        {
            return;
        }
        let (Some(Ok(Some(update))), Some(Ok(path))) =
            (&self.desktop.update_result, &self.desktop.update_staged)
        else {
            return;
        };
        let update = update.clone();
        let path = path.clone();
        self.desktop.update_opening = true;
        cx.notify();
        let task = cx.background_executor().spawn(async move {
            shellumi_core::update::reverify_staged_update(&update, &path)?;
            let directory = path.parent().ok_or("Missing update directory.")?;
            let program = match std::env::consts::OS {
                "windows" => "explorer.exe",
                "macos" => "open",
                "linux" => "xdg-open",
                _ => return Err("Unsupported update platform.".to_string()),
            };
            shellumi_core::process::background_command(program)
                .arg(directory)
                .spawn()
                .map_err(|e| format!("Could not open update folder: {e}"))?;
            Ok::<(), String>(())
        });
        cx.spawn(async move |app, cx| {
            let result = task.await;
            let _ = app.update(cx, |app, cx| {
                app.desktop.update_opening = false;
                if let Err(error) = result {
                    app.desktop.update_staged = Some(Err(error));
                }
                cx.notify();
            });
        })
        .detach();
    }

    #[cfg(target_os = "windows")]
    pub(super) fn schedule_portable_update(&mut self, cx: &mut Context<Self>) {
        if self.desktop.update_install_scheduled
            || self.desktop.update_opening
            || self.desktop.update_downloading
            || self.desktop.update_checking
        {
            return;
        }
        let (Some(Ok(Some(update))), Some(Ok(path))) =
            (&self.desktop.update_result, &self.desktop.update_staged)
        else {
            return;
        };
        let update = update.clone();
        let path = path.clone();
        self.desktop.update_opening = true;
        cx.notify();
        let task = cx
            .background_executor()
            .spawn(async move { crate::desktop_update::schedule(&update, &path) });
        cx.spawn(async move |app, cx| {
            let result = task.await;
            let _ = app.update(cx, |app, cx| {
                app.desktop.update_opening = false;
                match result {
                    Ok(()) => app.desktop.update_install_scheduled = true,
                    Err(error) => app.desktop.update_staged = Some(Err(error)),
                }
                cx.notify();
            });
        })
        .detach();
    }

    pub(super) fn apply_loaded_preferences(&mut self, saving_preferences: bool) {
        let prefs = &self.desktop.preferences;
        let shape = match prefs.cursor_shape.as_str() {
            "underline" => shellumi_terminal::CursorShape::Underline,
            "beam" => shellumi_terminal::CursorShape::Beam,
            _ => shellumi_terminal::CursorShape::Block,
        };
        for tab in &mut self.tabs {
            for pane in &mut tab.panes {
                pane.terminal.set_scrollback_limit(prefs.scrollback_lines);
                if saving_preferences {
                    pane.terminal
                        .set_recording_input_enabled(prefs.record_input_enabled);
                    pane.terminal.grid_mut().modes_mut().cursor_shape = shape;
                    pane.terminal.grid_mut().modes_mut().cursor_blink = prefs.cursor_blink;
                }
            }
            if let Some(browser) = &mut tab.sftp_state {
                browser.show_hidden = self.desktop.preferences.show_hidden_files;
            }
        }
    }

    pub(super) fn desktop_command(&mut self, command: Command, cx: &mut Context<Self>) {
        if self.desktop.busy {
            return;
        }
        let Some(path) = self.active_vault_db_path() else {
            self.desktop.message = Some("Local storage is unavailable.".into());
            cx.notify();
            return;
        };
        let refreshing = matches!(command, Command::Refresh);
        let saving_preferences = matches!(command, Command::SavePreferences(_));
        self.desktop.busy = true;
        self.desktop.message = None;
        let active_vault_id = self.active_vault_id.clone();
        let command_vault_id = active_vault_id.clone();
        let command_generation = self.vault_load_generation;
        let active_key = self.active_vault_key();
        let task = cx.background_executor().spawn(async move {
            let runtime = tokio::runtime::Builder::new_current_thread()
                .build()
                .map_err(|e| e.to_string())?;
            runtime.block_on(shellumi_storage::desktop::execute_scoped_with_key(
                &path,
                Some(&active_vault_id),
                command,
                active_key.as_ref(),
            ))
        });
        cx.spawn(async move |app, cx| {
            let result = task.await;
            let _ = app.update(cx, |app, cx| {
                app.desktop.busy = false;
                if app.active_vault_id != command_vault_id
                    || app.vault_load_generation != command_generation
                {
                    tracing::warn!("Discarded stale desktop command completion");
                    cx.notify();
                    return;
                }
                match result {
                    Ok(snapshot) => {
                        app.hosts = HostState::Loaded(snapshot.hosts);
                        app.desktop.groups = snapshot.groups;
                        app.snippets = snapshot.snippets;
                        app.snippet_package_specs = snapshot.snippet_packages;
                        app.workspaces = snapshot.workspaces;
                        app.identities = snapshot.identities;
                        crate::app_appearance::merge_vault_policy(
                            &mut app.desktop.preferences,
                            &snapshot.preferences,
                        );
                        app.apply_loaded_preferences(saving_preferences);
                        if !refreshing
                            && (app.page == Some("Known Hosts") || app.page == Some("Keychain"))
                        {
                            app.refresh_public_inventory(cx);
                        }
                        if !refreshing && app.page == Some("SFTP Files") {
                            app.refresh_local_files(cx);
                        }
                        if saving_preferences {
                            app.desktop.message = Some("Preferences saved locally.".into());
                        } else if !refreshing {
                            app.desktop.editor = None;
                            app.desktop.confirm = None;
                            app.desktop.message = Some("Saved locally.".into());
                            if app.is_active_vault_remote() {
                                app.sync_active_vault(cx);
                            }
                        }
                    }
                    Err(error) => app.desktop.message = Some(error),
                }
                cx.notify();
            });
        })
        .detach();
        cx.notify();
    }
    pub(super) fn navigate_page(
        &mut self,
        page: &'static str,
        window: Option<&mut Window>,
        cx: &mut Context<Self>,
    ) {
        if !self
            .inspector_coordinator
            .request_navigation(crate::ui::inspector::NavigationRequest::SwitchPage(page))
        {
            cx.notify();
            return;
        }

        let shell_integration_source = if page == SHELL_INTEGRATION_SETTINGS {
            self.active_tab_idx
                .and_then(|index| self.tabs.get(index))
                .and_then(|tab| {
                    let pane = tab.panes.get(tab.active_pane_idx)?;
                    (!pane.security_key_enrollment).then_some((
                        tab.id,
                        pane.id,
                        self.vault_load_generation,
                    ))
                })
        } else {
            None
        };
        let settings_destination = match page {
            SHELL_INTEGRATION_SETTINGS => Some(SHELL_INTEGRATION_SETTINGS),
            "About" => Some(settings::ABOUT_SETTINGS),
            _ => None,
        };
        let page = if let Some(section) = settings_destination {
            self.desktop.settings_section = section;
            self.desktop
                .settings_search
                .update(cx, |input, cx| input.set_value("", cx));
            "Settings"
        } else {
            page
        };

        if page != "Settings" {
            self.clear_shared_inventory_editor(cx);
        }
        self.vault_dropdown_open = false;
        self.tab_overflow_menu_open = false;
        self.sftp_context_menu = None;
        for desktop in self
            .tabs
            .iter_mut()
            .filter_map(|tab| tab.remote_desktop_state.as_mut())
        {
            desktop.tools_tab = None;
        }
        self.clear_inspector_forms();
        self.selected_host_id = None;
        self.team_modal = None;
        self.infra_modal = None;
        self.session_replay_modal = None;
        self.tunnel_modal = None;
        self.shell_integration_settings = ShellIntegrationSettingsState {
            source_pane: shell_integration_source,
            ..Default::default()
        };
        self.snippet_modal = None;
        self.batch_modal = None;
        self.diagnostics_modal = None;
        self.command_palette = None;
        self.desktop.editor = None;
        self.desktop.confirm = None;
        self.desktop.message = None;
        self.desktop.key_review = Default::default();
        self.desktop.fido_enrollment_scope = None;
        self.desktop.settings_font_menu = false;
        self.desktop.settings_theme_menu = false;
        self.desktop.settings_scheme_menu = false;
        self.desktop.settings_log_level_menu = false;
        self.desktop.settings_shell_menu = false;
        self.desktop.about_license_index = 0;
        self.desktop.about_license_menu = false;
        self.desktop.drive_advanced = false;
        self.desktop
            .drive_client_secret
            .update(cx, |input, cx| input.set_value("", cx));
        self.active_tab_idx = None;
        self.pending_terminal_split = None;
        self.measured_workspace_width = None;
        self.invalidate_layout();
        self.page = if page == "Hosts" {
            None
        } else if page == "Logs" {
            Some("Session Logs")
        } else {
            Some(page)
        };
        if page == "Terminal" {
            if let Some(index) = (!self.tabs.is_empty()).then_some(0) {
                if let Some(w) = window {
                    self.select_tab(Some(index), w, cx);
                } else {
                    self.page = None;
                    self.active_tab_idx = Some(index);
                }
            }
        }
        if self.page == Some("Session Logs") {
            self.open_session_replay_modal(cx);
        }
        if self.page == Some("Integrations") {
            self.initialize_infrastructure_page(cx);
            self.open_discovery_panel(cx);
        }
        if page == "Keychain" || page == "Known Hosts" {
            self.refresh_public_inventory(cx);
        }
        if page == "SFTP Files" {
            self.refresh_sftp_pane(true, cx);
            self.refresh_sftp_pane(false, cx);
        }
        cx.notify();
    }
    fn edit_library_item(&mut self, kind: EditorKind, id: Option<i64>, cx: &mut Context<Self>) {
        if matches!(kind, EditorKind::ExportBackup | EditorKind::RestoreBackup)
            && (self.is_active_vault_remote() || self.active_vault_key().is_none())
        {
            self.desktop.message =
                Some("Unlock a local vault before using encrypted backups.".into());
            cx.notify();
            return;
        }
        let snippet = id.and_then(|id| self.snippets.iter().find(|item| item.id == id));
        let workspace = id.and_then(|id| self.workspaces.iter().find(|item| item.id == id));
        let (name, description, tags, command) = if kind == EditorKind::Snippet {
            snippet
                .map(|s| {
                    (
                        s.name.as_str(),
                        s.description.as_deref().unwrap_or(""),
                        s.tags.join(", "),
                        s.command.clone(),
                    )
                })
                .unwrap_or(("", "", String::new(), String::new()))
        } else if kind == EditorKind::Workspace {
            workspace
                .map(|w| {
                    (
                        w.name.as_str(),
                        w.description.as_deref().unwrap_or(""),
                        w.tags.join(", "),
                        String::new(),
                    )
                })
                .unwrap_or(("", "", String::new(), String::new()))
        } else {
            ("", "", String::new(), String::new())
        };
        let host_ids = workspace
            .map(|w| w.sessions.iter().filter_map(|s| s.host_id).collect())
            .unwrap_or_default();
        let layout = workspace
            .and_then(|w| WorkspaceLayout::parse(&w.layout))
            .unwrap_or(WorkspaceLayout::Single)
            .as_str();
        let local_shell = workspace.is_none_or(|w| {
            w.sessions
                .iter()
                .any(|s| s.kind == WorkspaceSessionKind::Local)
        });
        self.desktop.editor = Some(Editor {
            kind,
            id,
            name: cx.new(|cx| TextInput::new(cx, name, "Display name")),
            description: cx.new(|cx| {
                let input = TextInput::new(cx, description, "Description");
                if matches!(kind, EditorKind::ExportBackup | EditorKind::RestoreBackup) {
                    input.masked()
                } else {
                    input
                }
            }),
            tags: cx.new(|cx| TextInput::new(cx, &tags, "Tags, separated by commas")),
            lines: command
                .split('\n')
                .map(|line| cx.new(|cx| TextInput::new(cx, line, "Command or script line")))
                .collect(),
            layout,
            host_ids,
            local_shell,
            identity_id: None,
        });
        self.desktop.message = None;
        cx.notify();
    }
    fn save_library_editor(&mut self, cx: &mut Context<Self>) {
        let Some(editor) = &self.desktop.editor else {
            return;
        };
        let name = editor.name.read(cx).value().trim().to_owned();
        let description = if matches!(
            editor.kind,
            EditorKind::ExportBackup | EditorKind::RestoreBackup
        ) {
            editor.description.read(cx).value().to_owned()
        } else {
            editor.description.read(cx).value().trim().to_owned()
        };
        let tags: Vec<String> = editor
            .tags
            .read(cx)
            .value()
            .split(',')
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_owned)
            .collect();
        let command = editor
            .lines
            .iter()
            .map(|line| line.read(cx).value().to_owned())
            .collect::<Vec<_>>()
            .join("\n");
        let action = match editor.kind {
            EditorKind::Snippet => {
                match shellumi_core::Snippet::new(name, command, Some(description), &tags) {
                    Ok(snippet) => Command::SaveSnippet {
                        id: editor.id,
                        snippet,
                    },
                    Err(error) => {
                        self.desktop.message = Some(error.to_string());
                        cx.notify();
                        return;
                    }
                }
            }
            EditorKind::Workspace => {
                if name.is_empty() {
                    self.desktop.message = Some("Give this workspace a name.".into());
                    cx.notify();
                    return;
                }
                let mut sessions = Vec::new();
                if editor.local_shell {
                    sessions.push(WorkspaceSession {
                        name: "Local shell".into(),
                        kind: WorkspaceSessionKind::Local,
                        destination: None,
                        host_id: None,
                        startup_command: None,
                        working_directory: None,
                        pane_index: 0,
                        excluded_from_broadcast: false,
                    });
                }
                if let HostState::Loaded(hosts) = &self.hosts {
                    for host in hosts
                        .iter()
                        .filter(|host| editor.host_ids.contains(&host.id))
                    {
                        let kind = if host.is_vnc() {
                            WorkspaceSessionKind::Vnc
                        } else if host.is_rdp() {
                            WorkspaceSessionKind::Rdp
                        } else {
                            WorkspaceSessionKind::Ssh
                        };
                        sessions.push(WorkspaceSession {
                            name: host.name.clone(),
                            kind,
                            destination: Some(host.destination.clone()),
                            host_id: Some(host.id),
                            startup_command: None,
                            working_directory: None,
                            pane_index: sessions.len(),
                            excluded_from_broadcast: false,
                        });
                    }
                }
                if sessions.is_empty() {
                    self.desktop.message = Some("Select at least one session.".into());
                    cx.notify();
                    return;
                }
                Command::SaveWorkspace {
                    id: editor.id,
                    name,
                    description,
                    layout: editor.layout.into(),
                    sessions,
                }
            }
            EditorKind::Import => Command::ImportSnippets(command),
            EditorKind::ImportHosts => Command::ImportHosts {
                config: command,
                default_user: name,
            },
            EditorKind::ExportBackup | EditorKind::RestoreBackup => {
                if self.is_active_vault_remote() || self.active_vault_key().is_none() {
                    self.desktop.message =
                        Some("Unlock a local vault before using encrypted backups.".into());
                    cx.notify();
                    return;
                }
                if name.trim().is_empty() {
                    self.desktop.message = Some("Enter a backup file path.".into());
                    cx.notify();
                    return;
                }
                let passphrase = shellumi_core::SecretString::new(description);
                if editor.kind == EditorKind::ExportBackup {
                    Command::ExportBackup {
                        path: name.into(),
                        passphrase,
                    }
                } else {
                    Command::RestoreBackup {
                        path: name.into(),
                        passphrase,
                    }
                }
            }
            EditorKind::Group => {
                let port = command.trim();
                let port = if port.is_empty() {
                    None
                } else {
                    match port.parse::<u16>() {
                        Ok(port) => Some(port),
                        Err(_) => {
                            self.desktop.message =
                                Some("Port must be a number from 1 to 65535.".into());
                            cx.notify();
                            return;
                        }
                    }
                };
                match shellumi_core::HostGroup::new(
                    &name,
                    if description.is_empty() {
                        None
                    } else {
                        Some(description.as_str())
                    },
                    port,
                    &tags,
                ) {
                    Ok(group) => Command::SaveGroup(group.with_identity_id(editor.identity_id)),
                    Err(error) => {
                        self.desktop.message = Some(error.to_string());
                        cx.notify();
                        return;
                    }
                }
            }
        };
        self.desktop_command(action, cx);
    }
    pub(crate) fn terminal_resources_enabled(&self) -> bool {
        self.desktop.preferences.terminal_resources_enabled
    }

    pub(crate) fn terminal_resources_interval(&self) -> std::time::Duration {
        std::time::Duration::from_secs(u64::from(
            self.desktop.preferences.terminal_resources_seconds,
        ))
    }

    pub(crate) fn host_logo_detection_enabled(&self) -> bool {
        self.desktop.preferences.host_logo_detection_enabled
    }

    pub(crate) fn host_reachability_enabled(&self) -> bool {
        self.desktop.preferences.host_reachability_enabled
    }

    pub(crate) fn host_reachability_interval(&self) -> std::time::Duration {
        std::time::Duration::from_secs(u64::from(
            self.desktop.preferences.host_reachability_seconds,
        ))
    }

    pub(crate) fn change_preference(
        &mut self,
        key: &'static str,
        delta: i32,
        cx: &mut Context<Self>,
    ) {
        if self.desktop.busy {
            return;
        }
        let mut preferences = self.desktop.preferences.clone();
        match key {
            "font" => {
                preferences.terminal_font_size =
                    (i32::from(preferences.terminal_font_size) + delta).clamp(10, 24) as u16
            }
            "font_reset" => preferences.terminal_font_size = 14,
            "line_height" => {
                preferences.terminal_line_height_percent =
                    (i32::from(preferences.terminal_line_height_percent) + delta).clamp(100, 200)
                        as u16;
            }
            "ui" => {
                preferences.ui_font_size =
                    (i32::from(preferences.ui_font_size) + delta).clamp(11, 18) as u16
            }
            "scrollback" => {
                preferences.scrollback_lines =
                    (preferences.scrollback_lines as i32 + delta).clamp(100, 50000) as usize
            }
            "hidden" => preferences.show_hidden_files = !preferences.show_hidden_files,
            "animations" => preferences.animations_enabled = !preferences.animations_enabled,
            "legacy_ssh" => {
                preferences.allow_legacy_ssh_algorithms = !preferences.allow_legacy_ssh_algorithms;
            }
            "ssh_v1" => preferences.allow_ssh_v1 = !preferences.allow_ssh_v1,
            "monitor_terminal" => {
                preferences.terminal_resources_enabled = !preferences.terminal_resources_enabled;
            }
            "monitor_host_logos" => {
                preferences.host_logo_detection_enabled = !preferences.host_logo_detection_enabled;
            }
            "monitor_hosts" => {
                preferences.host_reachability_enabled = !preferences.host_reachability_enabled;
            }
            "monitor_terminal_opacity" => {
                preferences.terminal_resources_opacity_percent =
                    (i32::from(preferences.terminal_resources_opacity_percent) + delta)
                        .clamp(0, 100) as u8;
            }
            "monitor_terminal_seconds" => {
                let range = shellumi_storage::desktop::TERMINAL_RESOURCES_INTERVAL;
                preferences.terminal_resources_seconds =
                    (i32::from(preferences.terminal_resources_seconds) + delta)
                        .clamp(i32::from(*range.start()), i32::from(*range.end()))
                        as u16;
            }
            "monitor_host_seconds" => {
                let range = shellumi_storage::desktop::HOST_REACHABILITY_INTERVAL;
                preferences.host_reachability_seconds =
                    (i32::from(preferences.host_reachability_seconds) + delta)
                        .clamp(i32::from(*range.start()), i32::from(*range.end()))
                        as u16;
            }
            "startup" => preferences.startup_overview = !preferences.startup_overview,
            "update_channel" => {
                if self.desktop.update_checking
                    || self.desktop.update_downloading
                    || self.desktop.update_opening
                {
                    return;
                }
                use shellumi_core::update::UpdateChannel;
                preferences.update_channel = match preferences.update_channel {
                    UpdateChannel::Stable => UpdateChannel::Preview,
                    UpdateChannel::Preview => UpdateChannel::Stable,
                };
                self.desktop.update_result = None;
                self.desktop.update_staged = None;
            }
            "automatic_update_check" => {
                preferences.automatic_update_check = !preferences.automatic_update_check;
            }
            "bell_mode" => {
                preferences.bell_mode = match preferences.bell_mode.as_str() {
                    "both" => "visual".to_string(),
                    "visual" => "audible".to_string(),
                    "audible" => "off".to_string(),
                    _ => "both".to_string(),
                };
            }
            "bell_volume" => {
                preferences.bell_volume =
                    (i32::from(preferences.bell_volume) + delta).clamp(0, 100) as u8;
            }
            "copy_on_select" => preferences.copy_on_select = !preferences.copy_on_select,
            "record_input" => preferences.record_input_enabled = !preferences.record_input_enabled,
            "font_ligatures" => preferences.font_ligatures = !preferences.font_ligatures,
            "osc52" => {
                preferences.osc52_policy = match preferences.osc52_policy.as_str() {
                    "deny" => "prompt".to_string(),
                    "prompt" => "allow_write".to_string(),
                    _ => "deny".to_string(),
                };
            }
            "cursor_shape" => {
                preferences.cursor_shape = match preferences.cursor_shape.as_str() {
                    "block" => "underline".to_string(),
                    "underline" => "beam".to_string(),
                    _ => "block".to_string(),
                };
            }
            "cursor_blink" => preferences.cursor_blink = !preferences.cursor_blink,
            "ligatures" => preferences.font_ligatures = !preferences.font_ligatures,
            "reset" => {
                if !preferences.reset_category(self.desktop.settings_section) {
                    return;
                }
            }
            _ => return,
        }
        let vault_policy = matches!(key, "osc52" | "record_input")
            || (key == "reset"
                && matches!(
                    self.desktop.settings_section,
                    "Security" | "Session Recording"
                ));
        if vault_policy {
            self.desktop_command(Command::SavePreferences(preferences), cx);
        } else {
            let monitoring_only = key == "animations"
                || key.starts_with("monitor_")
                || (key == "reset" && self.desktop.settings_section == "Monitoring");
            self.save_device_preferences_and_apply(preferences, !monitoring_only, cx);
        }
    }

    pub(crate) fn set_local_shell_profile(&mut self, profile: &str, cx: &mut Context<Self>) {
        if self.desktop.busy {
            return;
        }
        let mut preferences = self.desktop.preferences.clone();
        preferences.local_shell = profile.to_owned();
        self.save_device_preferences(preferences, cx);
    }

    fn save_device_preferences(&mut self, preferences: Preferences, cx: &mut Context<Self>) {
        self.save_device_preferences_and_apply(preferences, true, cx);
    }

    pub(crate) fn set_drive_auto_sync(&mut self, minutes: Option<u16>, cx: &mut Context<Self>) {
        if self.desktop.busy || !self.eligible_drive_auto_vault() {
            return;
        }
        let Some(database) = self.database.clone() else {
            return;
        };
        let vault = self.active_vault_id.clone();
        if minutes.is_none() {
            self.drive_auto.cancel();
            self.stop_automatic_drive_in_windows(&vault, false);
        }
        self.desktop.busy = true;
        let task = cx.background_executor().spawn(async move {
            crate::app_appearance::save_drive_auto_preference(&database, vault, minutes)
        });
        cx.spawn(async move |app, cx| {
            let result = task.await;
            let _ = app.update(cx, |app, cx| {
                app.desktop.busy = false;
                match result {
                    Ok(saved) => {
                        app.desktop.preferences.drive_auto_sync_minutes = saved;
                        app.desktop.message =
                            Some("Automatic Google Drive sync setting saved.".into());
                        app.ensure_drive_auto_timer(cx);
                    }
                    Err(_) => {
                        tracing::warn!("Could not save automatic Google Drive sync preference");
                        app.desktop.message =
                            Some("Could not save the automatic sync setting.".into());
                    }
                }
                cx.notify();
            });
        })
        .detach();
        cx.notify();
    }

    fn save_device_preferences_and_apply(
        &mut self,
        preferences: Preferences,
        apply_terminal_prefs: bool,
        cx: &mut Context<Self>,
    ) {
        if self.desktop.busy {
            return;
        }
        let Some(database) = self.database.clone() else {
            self.desktop.message = Some("Device settings storage is unavailable.".into());
            cx.notify();
            return;
        };
        self.desktop.busy = true;
        let task_preferences = preferences.clone();
        let task = cx.background_executor().spawn(async move {
            crate::app_appearance::save_device_preferences(&database, &task_preferences)
        });
        cx.spawn(async move |app, cx| {
            let result = task.await;
            let _ = app.update(cx, |app, cx| {
                app.desktop.busy = false;
                match result {
                    Ok(()) => {
                        let mut updated = preferences;
                        crate::app_appearance::merge_vault_policy(
                            &mut updated,
                            &app.desktop.preferences,
                        );
                        app.desktop.preferences = updated;
                        if apply_terminal_prefs {
                            app.apply_loaded_preferences(true);
                        }
                        app.desktop.message = Some("Application preferences saved.".into());
                    }
                    Err(_) => {
                        tracing::warn!("Could not save application preferences");
                        app.desktop.message =
                            Some("Could not save application preferences.".into());
                    }
                }
                cx.notify();
            });
        })
        .detach();
        cx.notify();
    }

    pub(crate) fn set_terminal_font(&mut self, font: TerminalFont, cx: &mut Context<Self>) {
        self.desktop.settings_font_menu = false;
        if self.desktop.busy || !crate::terminal_fonts::available(font) {
            cx.notify();
            return;
        }
        let mut preferences = self.desktop.preferences.clone();
        preferences.terminal_font = font;
        self.save_device_preferences(preferences, cx);
        cx.notify();
    }

    pub(crate) fn set_terminal_theme(&mut self, theme: TerminalTheme, cx: &mut Context<Self>) {
        self.desktop.settings_theme_menu = false;
        if self.desktop.busy {
            cx.notify();
            return;
        }
        let mut preferences = self.desktop.preferences.clone();
        preferences.terminal_theme = theme;
        self.save_device_preferences(preferences, cx);
        cx.notify();
    }

    fn vault_inventory_empty(
        &self,
        icon: crate::ui::icon::IconName,
        title: &'static str,
        detail: &'static str,
    ) -> gpui::Div {
        let unavailable = if self.unlock_vault_modal.is_some() {
            Some("Unlock the active vault to see this inventory.")
        } else {
            match &self.hosts {
                HostState::Loading => Some("Opening the active vault…"),
                HostState::NoDatabase => Some("Vault storage is unavailable."),
                HostState::MigrationRequired(_) => {
                    Some("Complete migration to see this inventory.")
                }
                HostState::Error(_) => {
                    Some("Could not open this inventory. Reload the vault and try again.")
                }
                HostState::Loaded(_) => None,
            }
        };
        if let Some(message) = unavailable {
            return div()
                .w_full()
                .h_full()
                .flex()
                .items_center()
                .justify_center()
                .child(muted(message));
        }
        shellumi_ui::components::empty_state::empty_state(
            crate::ui::icon::Icon::new(icon).size(28.0),
            title,
            detail,
        )
    }

    pub(super) fn render_desktop_page(
        &self,
        page: &'static str,
        cx: &mut Context<Self>,
    ) -> gpui::Div {
        if page == "SFTP Files" {
            return self.render_sftp_redesigned_dual_pane(cx);
        }
        let (view, is_full_view) = match page {
            "Keychain" | "Known Hosts" => (self.public_inventory_page(page, cx), true),
            "Snippets" => (self.snippets_page(cx), true),
            "Settings" => (self.settings_page(cx), true),
            "What's New" => (self.whats_new_page(cx), true),
            "Workspaces" => (self.workspaces_page(cx), true),
            "Port Forwarding" => (self.tools_page(page, cx), true),
            "Session Logs" => (self.session_logs_page(cx), true),
            "Overview" => (self.overview_page(cx), false),
            "Integrations" if self.infra_modal.is_some() => (self.tools_page(page, cx), true),
            "Terminal" => (self.sessions_page(false, cx), false),
            _ => (self.tools_page(page, cx), false),
        };
        let mut body = if is_full_view {
            view
        } else {
            div()
                .flex_1()
                .min_w_0()
                .min_h_0()
                .h_full()
                .flex()
                .flex_col()
                .overflow_hidden()
                .child(
                    div()
                        .id("page-scroll")
                        .flex_1()
                        .min_h_0()
                        .overflow_y_scroll()
                        .p_6()
                        .child(view),
                )
        };
        if self.desktop.busy {
            body = body.child(div().px_6().py_2().text_sm().child("Saving…"));
        }
        body
    }

    pub(crate) fn refresh_notice_timeout(&mut self, cx: &mut Context<Self>) {
        if self.desktop.notice_observed == self.desktop.message {
            return;
        }
        let previous = std::mem::replace(
            &mut self.desktop.notice_observed,
            self.desktop.message.clone(),
        );
        self.desktop.notice_generation = self.desktop.notice_generation.wrapping_add(1);
        let generation = self.desktop.notice_generation;
        self.desktop.notice_exiting = None;
        let Some(message) = self.desktop.message.clone() else {
            if self.desktop.preferences.animations_enabled {
                self.desktop.notice_exiting = previous;
            }
            if self.desktop.notice_exiting.is_some() {
                cx.spawn(async move |app, cx| {
                    cx.background_executor()
                        .timer(shellumi_ui::motion::NOTICE_EXIT)
                        .await;
                    let _ = app.update(cx, |app, cx| {
                        if app.desktop.notice_generation == generation {
                            app.desktop.notice_exiting = None;
                            cx.notify();
                        }
                    });
                })
                .detach();
            }
            return;
        };
        cx.spawn(async move |app, cx| {
            cx.background_executor()
                .timer(std::time::Duration::from_secs(5))
                .await;
            let _ = app.update(cx, |app, cx| {
                if app.desktop.notice_generation == generation
                    && app.desktop.message.as_ref() == Some(&message)
                {
                    app.desktop.message = None;
                    cx.notify();
                }
            });
        })
        .detach();
    }

    pub(crate) fn transient_notice_slot(&self, cx: &mut Context<Self>) -> gpui::Div {
        use shellumi_ui::{components::notice, motion};
        let enabled = self.desktop.preferences.animations_enabled;
        // Keep notices below the workspace, not over the terminal grid.
        // Compact terminal views mount this lane only while a notice is visible.
        let slot = div()
            .h(px(36.0))
            .w_full()
            .min_w_0()
            .flex_shrink_0()
            .overflow_hidden();
        if let Some(message) = &self.desktop.message {
            let card = notice::transient_notice(
                message.clone(),
                cx.listener(|app, _, _, cx| {
                    app.desktop.message = None;
                    cx.notify();
                }),
            );
            return slot.child(motion::enter(
                card,
                ("notice-open", self.desktop.notice_generation),
                enabled,
                motion::Entrance::Notice,
            ));
        }
        if enabled {
            if let Some(message) = &self.desktop.notice_exiting {
                return slot.child(motion::notice_exit(
                    notice::transient_notice_visual(message.clone()),
                    ("notice-close", self.desktop.notice_generation),
                ));
            }
        }
        slot
    }

    fn tools_page(&self, page: &'static str, cx: &mut Context<Self>) -> gpui::Div {
        if page == "Vaults" {
            if let Some(modal) = &self.team_modal {
                return div().child(self.render_team_modal(modal, cx));
            }
        }
        if page == "Integrations" {
            if let Some(modal) = &self.infra_modal {
                return div()
                    .size_full()
                    .min_h_0()
                    .child(self.render_infrastructure_page(modal, cx));
            }
        }
        match page {
            "Port Forwarding" => {
                if let Some(modal) = &self.tunnel_modal {
                    return div().child(self.render_tunnel_modal(modal, cx));
                }
                use self::public_inventory::{
                    inventory_grid, inventory_name_cell, inventory_table, inventory_table_row,
                    inventory_text_cell,
                };
                let list_mode = self.desktop.tunnels_list;
                let action_bar = inventory_toolbar(
                    "port-forwarding-action-bar",
                    shellumi_ui::components::button::AppButton::responsive_toolbar(
                        "new-tunnel-btn",
                        crate::ui::icon::Icon::new(crate::ui::icon::IconName::PortForwarding)
                            .size(20.0),
                        "New tunnel",
                        shellumi_ui::components::button::ButtonVariant::Primary,
                        false,
                        false,
                    )
                    .on_click(cx.listener(|app, _, _, cx| {
                        app.open_tunnel_inspector_mode(
                            None,
                            crate::ui::inspector::InspectorMode::Create,
                            cx,
                        );
                    })),
                    inventory_view_toggle(
                        "tunnel-view-toggle",
                        list_mode,
                        crate::app_appearance::InventorySection::Tunnels,
                        cx,
                    ),
                );
                let content_scroll = if self.tunnels.is_empty() {
                    div()
                        .id("port-forwarding-content-scroll")
                        .flex_1()
                        .min_h_0()
                        .overflow_y_scroll()
                        .p_6()
                        .child(self.vault_inventory_empty(
                            crate::ui::icon::IconName::PortForwarding,
                            "No tunnels yet",
                            "Choose New tunnel to save an SSH forwarding rule.",
                        ))
                } else {
                    let mut list = if list_mode {
                        inventory_table(&["NAME", "ENDPOINTS", "STATUS", "ACTIONS"])
                    } else {
                        inventory_grid()
                    };
                    for tunnel in &self.tunnels {
                        let tid = tunnel.id;
                        let tname = tunnel.name.clone();
                        let tname_del = tunnel.name.clone();
                        let is_running = self
                            .tabs
                            .iter()
                            .any(|t| t.name == format!("Tunnel: {}", tunnel.name));
                        let type_label = match tunnel.rule.forwarding_type {
                            shellumi_core::ForwardingType::Local => "Local (-L)",
                            shellumi_core::ForwardingType::Remote => "Remote (-R)",
                            shellumi_core::ForwardingType::Dynamic => "Dynamic (-D)",
                        };
                        let bind_str = format!(
                            "{}:{}",
                            tunnel.rule.bind_address.as_deref().unwrap_or("127.0.0.1"),
                            tunnel.rule.bind_port
                        );
                        let dest_str = if tunnel.rule.forwarding_type
                            == shellumi_core::ForwardingType::Dynamic
                        {
                            "SOCKS5".to_string()
                        } else {
                            format!(
                                "{}:{}",
                                tunnel.rule.target_host.as_deref().unwrap_or("—"),
                                tunnel
                                    .rule
                                    .target_port
                                    .map(|p| p.to_string())
                                    .unwrap_or_else(|| "—".into())
                            )
                        };
                        let gw_name = tunnel
                            .host_id
                            .and_then(|hid| match &self.hosts {
                                HostState::Loaded(hosts) => {
                                    hosts.iter().find(|h| h.id == hid).map(|h| h.name.clone())
                                }
                                _ => None,
                            })
                            .unwrap_or_else(|| "No gateway host".into());

                        let actions = div()
                            .flex()
                            .items_center()
                            .flex_wrap()
                            .gap_2()
                            .child(
                                button(
                                    ("tunnel-toggle-btn", tid as usize),
                                    if is_running { "Stop" } else { "Start" },
                                )
                                .on_click(cx.listener(
                                    move |app, _, window, cx| {
                                        cx.stop_propagation();
                                        app.toggle_saved_tunnel(tid, window, cx);
                                    },
                                )),
                            )
                            .child(button(("tunnel-edit-btn", tid as usize), "Edit").on_click(
                                cx.listener(move |app, _, _, cx| {
                                    cx.stop_propagation();
                                    app.open_tunnel_inspector_mode(
                                        Some(tid),
                                        crate::ui::inspector::InspectorMode::Edit,
                                        cx,
                                    );
                                }),
                            ))
                            .child(button(("tunnel-del-btn", tid as usize), "Delete").on_click(
                                cx.listener(move |app, _, _, cx| {
                                    cx.stop_propagation();
                                    app.delete_confirm =
                                        Some(crate::DeleteTarget::Tunnel(tid, tname_del.clone()));
                                    cx.notify();
                                }),
                            ));
                        if list_mode {
                            list = list.child(
                                inventory_table_row(false)
                                    .id(("tunnel-table-row", tid as usize))
                                    .cursor_pointer()
                                    .hover(|s| s.bg(rgb(MacTheme::SURFACE_HOVER)))
                                    .on_click(cx.listener(move |app, _, _, cx| {
                                        app.open_tunnel_inspector_mode(
                                            Some(tid),
                                            crate::ui::inspector::InspectorMode::View,
                                            cx,
                                        );
                                    }))
                                    .child(inventory_name_cell("port_forwarding", tname))
                                    .child(inventory_text_cell(format!(
                                        "{bind_str} → {dest_str} · via {gw_name}"
                                    )))
                                    .child(inventory_text_cell(format!(
                                        "{type_label} · {}",
                                        if is_running { "Running" } else { "Stopped" },
                                    )))
                                    .child(div().flex_1().min_w_0().child(actions)),
                            );
                            continue;
                        }
                        list = list.child(
                            div()
                                .id(("tunnel-row", tid as usize))
                                .w(px(340.0))
                                .max_w_full()
                                .min_w_0()
                                .flex_shrink_0()
                                .flex()
                                .flex_col()
                                .items_start()
                                .justify_between()
                                .gap_3()
                                .px_4()
                                .py_3()
                                .rounded_lg()
                                .bg(rgb(MacTheme::SURFACE))
                                .border_1()
                                .border_color(rgb(MacTheme::BORDER))
                                .cursor_pointer()
                                .hover(|s| s.bg(rgb(MacTheme::SURFACE_HOVER)))
                                .on_click(cx.listener(move |app, _, _, cx| {
                                    app.open_tunnel_inspector_mode(
                                        Some(tid),
                                        crate::ui::inspector::InspectorMode::View,
                                        cx,
                                    );
                                }))
                                .child(
                                    div()
                                        .flex()
                                        .flex_col()
                                        .gap_1()
                                        .min_w_0()
                                        .child(
                                            div()
                                                .flex()
                                                .items_center()
                                                .gap_2()
                                                .child(
                                                    div()
                                                        .text_sm()
                                                        .font_weight(FontWeight::SEMIBOLD)
                                                        .text_color(rgb(MacTheme::TEXT_PRIMARY))
                                                        .child(tname),
                                                )
                                                .child(
                                                    div()
                                                        .px_2()
                                                        .py_0p5()
                                                        .rounded_md()
                                                        .bg(rgb(MacTheme::SURFACE_ACTIVE))
                                                        .text_xs()
                                                        .text_color(rgb(MacTheme::TEXT_SECONDARY))
                                                        .child(type_label),
                                                )
                                                .child(
                                                    div()
                                                        .px_2()
                                                        .py_0p5()
                                                        .rounded_md()
                                                        .bg(if is_running {
                                                            rgba(0x22c55e22)
                                                        } else {
                                                            rgba(0x64748b22)
                                                        })
                                                        .text_xs()
                                                        .text_color(if is_running {
                                                            rgb(MacTheme::SUCCESS)
                                                        } else {
                                                            rgb(MacTheme::TEXT_TERTIARY)
                                                        })
                                                        .child(if is_running {
                                                            "Running"
                                                        } else {
                                                            "Stopped"
                                                        }),
                                                ),
                                        )
                                        .child(
                                            div()
                                                .text_xs()
                                                .text_color(rgb(MacTheme::TEXT_SECONDARY))
                                                .child(format!(
                                                    "{bind_str} → {dest_str} · via {gw_name}"
                                                )),
                                        ),
                                )
                                .child(actions),
                        );
                    }
                    div()
                        .id("port-forwarding-content-scroll")
                        .flex_1()
                        .min_h_0()
                        .overflow_y_scroll()
                        .p_6()
                        .child(list)
                };
                div()
                    .flex_1()
                    .min_w_0()
                    .h_full()
                    .flex()
                    .flex_col()
                    .bg(rgb(MacTheme::CONTENT_BG))
                    .child(action_bar)
                    .child(content_scroll)
            }
            _ => empty("Workspace", "Select a section from the navigation."),
        }
    }
    pub(super) fn desktop_overlays(
        &self,
        mut root: gpui::Stateful<gpui::Div>,
        cx: &mut Context<Self>,
    ) -> gpui::Stateful<gpui::Div> {
        if let Some(editor) = &self.desktop.editor {
            let title = match editor.kind {
                EditorKind::Snippet => {
                    if editor.id.is_some() {
                        "Edit snippet"
                    } else {
                        "New snippet"
                    }
                }
                EditorKind::Workspace => {
                    if editor.id.is_some() {
                        "Edit workspace"
                    } else {
                        "New workspace"
                    }
                }
                EditorKind::Import => "Import snippet package",
                EditorKind::ImportHosts => "Import OpenSSH config",
                EditorKind::Group => "Group settings",
                EditorKind::ExportBackup => "Export encrypted backup",
                EditorKind::RestoreBackup => "Restore encrypted backup",
            };
            let mut body = div()
                .id("library-editor-scroll")
                .max_h(px(480.0))
                .overflow_y_scroll()
                .flex()
                .flex_col()
                .gap_3();
            if editor.kind == EditorKind::Snippet || editor.kind == EditorKind::Workspace {
                body = body
                    .child(host_form_field("Display name", editor.name.clone()))
                    .child(host_form_field("Description", editor.description.clone()));
            }
            if matches!(
                editor.kind,
                EditorKind::ExportBackup | EditorKind::RestoreBackup
            ) {
                body=body.child(host_form_field("Backup file path",editor.name.clone())).child(host_form_field("Backup passphrase",editor.description.clone())).child(muted(if editor.kind==EditorKind::ExportBackup{"Choose a new file path and a passphrase of at least 12 characters. Remember the passphrase; it cannot be recovered."}else{"Restoring merges backup records into this local database. Decryption errors leave the database unchanged."}));
            } else if editor.kind == EditorKind::Group {
                body = body
                    .child(host_form_field("Group name", editor.name.clone()))
                    .child(host_form_field(
                        "Default username (optional)",
                        editor.description.clone(),
                    ))
                    .child(host_form_field(
                        "Default port (optional)",
                        editor.lines[0].clone(),
                    ))
                    .child(host_form_field("Inherited tags", editor.tags.clone()))
                    .child(self.identity_picker(editor.identity_id, true, cx));
            } else if editor.kind == EditorKind::Workspace {
                let mut layouts = div().flex().gap_2();
                for layout in ["single", "vertical", "horizontal", "grid"] {
                    layouts = layouts.child(
                        shellumi_ui::components::button::AppButton::control(
                            gpui::SharedString::from(format!("layout-{layout}")),
                            shellumi_ui::components::button::ButtonVariant::Secondary,
                            shellumi_ui::components::button::ButtonSize::Md,
                            editor.layout == layout,
                        )
                        .child(layout)
                        .on_click(cx.listener(move |app, _, _, cx| {
                            if let Some(editor) = &mut app.desktop.editor {
                                editor.layout = layout;
                            }
                            cx.notify();
                        })),
                    );
                }
                body = body.child(heading("Layout")).child(layouts);
                body = body.child(
                    button(
                        "workspace-local",
                        if editor.local_shell {
                            "✓ Local shell"
                        } else {
                            "Local shell"
                        },
                    )
                    .on_click(cx.listener(|app, _, _, cx| {
                        if let Some(editor) = &mut app.desktop.editor {
                            editor.local_shell = !editor.local_shell;
                        }
                        cx.notify();
                    })),
                );
                if let HostState::Loaded(hosts) = &self.hosts {
                    for host in hosts.iter().filter(|host| host.is_ssh()) {
                        let id = host.id;
                        body = body.child(
                            button(
                                ("workspace-host", id as u64),
                                format!(
                                    "{} {}",
                                    if editor.host_ids.contains(&id) {
                                        "✓"
                                    } else {
                                        "+"
                                    },
                                    host.name
                                ),
                            )
                            .on_click(cx.listener(
                                move |app, _, _, cx| {
                                    if let Some(editor) = &mut app.desktop.editor {
                                        if editor.host_ids.contains(&id) {
                                            editor.host_ids.retain(|host| *host != id);
                                        } else {
                                            editor.host_ids.push(id);
                                        }
                                    }
                                    cx.notify();
                                },
                            )),
                        );
                    }
                }
            } else {
                if editor.kind == EditorKind::ImportHosts {
                    body=body.child(host_form_field("Default username for entries without User",editor.name.clone())).child(muted("Only named hosts and connection destinations are imported; wildcard blocks are ignored."));
                }
                if editor.kind == EditorKind::Snippet {
                    body = body.child(host_form_field("Tags", editor.tags.clone()));
                }
                body = body.child(
                    div()
                        .flex()
                        .justify_between()
                        .child(heading(if editor.kind == EditorKind::Import {
                            "JSON package"
                        } else {
                            "Script · {{variable}} or {{variable:-default}}"
                        }))
                        .child(
                            button("paste-editor-script", "Paste from clipboard").on_click(
                                cx.listener(|app, _, _, cx| {
                                    if let Some(text) =
                                        cx.read_from_clipboard().and_then(|item| item.text())
                                    {
                                        if let Some(editor) = &mut app.desktop.editor {
                                            editor.lines = text
                                                .split('\n')
                                                .map(|line| {
                                                    cx.new(|cx| {
                                                        TextInput::new(cx, line, "Script line")
                                                    })
                                                })
                                                .collect();
                                        }
                                    }
                                    cx.notify();
                                }),
                            ),
                        ),
                );
                for (index, line) in editor.lines.iter().enumerate() {
                    body = body.child(
                        div()
                            .flex()
                            .items_center()
                            .gap_2()
                            .child(
                                div()
                                    .w(px(24.0))
                                    .text_xs()
                                    .text_color(rgb(MacTheme::TEXT_TERTIARY))
                                    .child((index + 1).to_string()),
                            )
                            .child(div().flex_1().child(line.clone()))
                            .child(button(("remove-script-line", index), "−").on_click(
                                cx.listener(move |app, _, _, cx| {
                                    if let Some(editor) = &mut app.desktop.editor {
                                        if editor.lines.len() > 1 {
                                            editor.lines.remove(index);
                                        }
                                    }
                                    cx.notify();
                                }),
                            )),
                    );
                }
                body = body.child(
                    button("add-script-line", "+ Add line").on_click(cx.listener(
                        |app, _, _, cx| {
                            let input = cx.new(|cx| TextInput::new(cx, "", "Script line"));
                            if let Some(editor) = &mut app.desktop.editor {
                                editor.lines.push(input);
                            }
                            cx.notify();
                        },
                    )),
                );
            }
            let mut modal = panel()
                .w_full()
                .max_w(px(760.0))
                .max_h(px(640.0))
                .flex()
                .flex_col()
                .gap_4()
                .p_5()
                .child(
                    div()
                        .text_lg()
                        .font_weight(FontWeight::BOLD)
                        .text_color(rgb(MacTheme::TEXT_PRIMARY))
                        .child(title),
                )
                .child(body);
            if let Some(error) = &self.desktop.message {
                modal = modal.child(muted(error.clone()));
            }
            modal = modal.child(
                div()
                    .flex()
                    .justify_end()
                    .gap_2()
                    .child(
                        button("cancel-library-edit", "Cancel").on_click(cx.listener(
                            |app, _, _, cx| {
                                app.desktop.editor = None;
                                cx.notify();
                            },
                        )),
                    )
                    .child(
                        primary(
                            "save-library-edit",
                            if self.desktop.busy {
                                "Saving…"
                            } else {
                                "Save"
                            },
                        )
                        .on_click(cx.listener(|app, _, _, cx| app.save_library_editor(cx))),
                    ),
            );
            root = root.child(
                div()
                    .id("library-editor-overlay")
                    .occlude()
                    .absolute()
                    .inset_0()
                    .bg(rgba(0x030305dd))
                    .flex()
                    .items_center()
                    .justify_center()
                    .p_6()
                    .child(modal),
            );
        }
        if let Some((message, command)) = &self.desktop.confirm {
            let command = command.clone();
            let confirm_btn = crate::ui::components::button::AppButton::new(
                "confirm-library-delete",
                "Delete",
                crate::ui::components::button::ButtonVariant::Danger,
            )
            .on_click(cx.listener(move |app, _, _, cx| {
                app.desktop_command(command.clone(), cx);
            }));

            let cancel_btn = crate::ui::components::button::AppButton::new(
                "cancel-library-delete",
                "Cancel",
                crate::ui::components::button::ButtonVariant::Ghost,
            )
            .on_click(cx.listener(|app, _, _, cx| {
                app.desktop.confirm = None;
                cx.notify();
            }));

            let actions = div()
                .flex()
                .items_center()
                .justify_end()
                .gap_2()
                .child(cancel_btn)
                .child(confirm_btn);

            let alert = crate::ui::components::safety_alert::alert_dialog(
                message.clone(),
                "Confirm this change to the local record. Existing terminal sessions are not affected.",
                None,
                true,
                actions,
            );

            root = root.child(
                crate::ui::components::safety_alert::alert_backdrop(alert)
                    .id("library-confirm-overlay")
                    .occlude(),
            );
        }
        if let Some(modal) = &self.snippet_modal {
            root = root.child(self.render_snippet_modal(modal, cx));
        }
        if let Some(modal) = &self.batch_modal {
            root = root.child(self.render_batch_modal(modal, cx));
        }
        if let Some(palette) = &self.command_palette {
            root = root.child(self.render_command_palette(palette, cx));
        }
        if let Some(modal) = &self.team_modal {
            if self.page != Some("Vaults") {
                root = root.child(self.render_team_modal(modal, cx));
            }
        }
        if let Some(modal) = &self.diagnostics_modal {
            root = root.child(self.render_diagnostics_modal(modal, cx));
        }
        if let Some(modal) = &self.tunnel_modal {
            if self.page != Some("Port Forwarding") {
                root = root.child(self.render_tunnel_modal(modal, cx));
            }
        }
        if let Some(modal) = &self.create_vault_modal {
            root = root.child(self.render_create_vault_modal(modal, cx));
        }
        if let Some(modal) = &self.unlock_vault_modal {
            root = root.child(self.render_unlock_vault_modal(modal, cx));
        }
        if let Some(modal) = &self.invite_modal {
            root = root.child(self.render_invite_team_modal(modal, cx));
        }
        if let Some(modal) = &self.setup_wizard_modal {
            root = root.child(self.render_setup_wizard_modal(modal, cx));
        }
        root
    }
}

impl Shellumi {
    pub(super) fn host_library_actions(&self, cx: &mut Context<Self>) -> gpui::Div {
        div()
            .flex()
            .gap_2()
            .child(
                icon_button("import-host-config", "import", "Import OpenSSH config").on_click(
                    cx.listener(|app, _, _, cx| {
                        app.edit_library_item(EditorKind::ImportHosts, None, cx)
                    }),
                ),
            )
            .child(
                icon_button("export-host-config", "export", "Copy OpenSSH config").on_click(
                    cx.listener(|app, _, _, cx| {
                        if let HostState::Loaded(hosts) = &app.hosts {
                            let entries = hosts
                                .iter()
                                .map(|host| {
                                    shellumi_core::HostConfigEntry::new(
                                        host.name.clone(),
                                        host.destination.clone(),
                                    )
                                })
                                .collect::<Vec<_>>();
                            cx.write_to_clipboard(gpui::ClipboardItem::new_string(
                                shellumi_core::export_ssh_config(&entries),
                            ));
                            app.desktop.message =
                                Some("OpenSSH config copied to clipboard.".into());
                            cx.notify();
                        }
                    }),
                ),
            )
    }
}

pub(super) fn terminal_dimensions(
    width: f32,
    height: f32,
    cell_width: f32,
    line_height: f32,
) -> (usize, usize) {
    let rows = (height.max(0.0) / line_height.max(1.0)).floor() as usize;
    let cols = (width.max(0.0) / cell_width.max(1.0)).floor() as usize;
    (rows.clamp(2, 500), cols.clamp(10, 500))
}

impl Shellumi {
    pub(super) fn identity_picker(
        &self,
        selected: Option<i64>,
        group: bool,
        cx: &mut Context<Self>,
    ) -> gpui::Div {
        let mut choices = div()
            .id(if group {
                "group-identities"
            } else {
                "host-identities"
            })
            .max_h(px(120.0))
            .overflow_y_scroll()
            .flex()
            .flex_col()
            .gap_1();
        let mut entries = vec![(
            None,
            if group {
                "System OpenSSH defaults".to_string()
            } else {
                "Inherit group identity / OpenSSH defaults".to_string()
            },
        )];
        entries.extend(self.identities.iter().map(|identity| {
            let key_detail = identity
                .key_path
                .as_deref()
                .or(identity.certificate_path.as_deref())
                .unwrap_or(&identity.username);
            (
                Some(identity.id),
                format!(
                    "🔑 {} ({}) · {}",
                    identity.name,
                    identity.auth_method.as_str(),
                    key_detail
                ),
            )
        }));
        for (index, (id, label)) in entries.into_iter().enumerate() {
            choices = choices.child(
                button(
                    (
                        if group {
                            "group-identity"
                        } else {
                            "host-identity"
                        },
                        index,
                    ),
                    format!("{}{}", if selected == id { "✓ " } else { "" }, label),
                )
                .on_click(cx.listener(move |app, _, _, cx| {
                    if group {
                        if let Some(editor) = &mut app.desktop.editor {
                            editor.identity_id = id;
                        }
                    } else if let Some(form) = &mut app.form {
                        form.identity_id = id;
                    }
                    cx.notify();
                })),
            );
        }
        div()
            .flex()
            .flex_col()
            .gap_1()
            .child(heading("Connection identity"))
            .child(muted("Identity username overrides host username. Saved secrets require a trusted host key."))
            .child(choices)
            .child(
                button(
                    if group {
                        "refresh-group-identities"
                    } else {
                        "refresh-host-identities"
                    },
                    "Refresh identities",
                )
                .on_click(cx.listener(|app, _, _, cx| app.desktop_command(Command::Refresh, cx))),
            )
    }
}

#[cfg(test)]
mod tests {
    #[test]
    fn primary_button_registers_interaction_styles_once() {
        let _ = super::primary("regression-primary", "Save");
    }

    #[test]
    fn terminal_grid_fits_viewport_and_stays_bounded_during_resize() {
        assert_eq!(
            super::terminal_dimensions(800.0, 480.0, 10.0, 20.0),
            (24, 80)
        );
        assert_eq!(
            super::terminal_dimensions(400.0, 240.0, 10.0, 20.0),
            (12, 40)
        );
        assert_eq!(super::terminal_dimensions(-1.0, 0.0, 0.0, 0.0), (2, 10));
        assert_eq!(super::terminal_dimensions(1e9, 1e9, 1.0, 1.0), (500, 500));
    }
}
