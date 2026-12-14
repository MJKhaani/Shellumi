//! Desktop settings page.
use super::*;
use shellumi_ui::components::{
    action_icon::ActionIcon,
    button::{AppButton, ButtonSize, ButtonVariant},
};

pub(super) const ABOUT_SETTINGS: &str = "About Shellumi";

impl Shellumi {
    pub(super) fn settings_page(&self, cx: &mut Context<Self>) -> gpui::Div {
        let mut categories = div().flex().flex_col().gap_1().child(muted("APPLICATION"));
        let query = self
            .desktop
            .settings_search
            .read(cx)
            .value()
            .trim()
            .to_lowercase();
        for (section, icon, group) in [
            ("General", "settings", ""),
            ("Appearance", "display_resolution", ""),
            ("Keyboard Shortcuts", "remote_keyboard", ""),
            ("Connections", "connect", "CONNECTIONS"),
            ("Terminal", "terminal", ""),
            (SHELL_INTEGRATION_SETTINGS, "terminal", ""),
            ("Files", "sftp", ""),
            ("Security", "security_audit", "DATA & SECURITY"),
            ("Session Recording", "session_record", ""),
            ("Monitoring", "terminal", ""),
            ("Synchronization", "cloud_sync", ""),
            ("Updates", "settings", "SYSTEM"),
            ("Notifications", "bell", ""),
            ("Diagnostics", "diagnostics", ""),
            (ABOUT_SETTINGS, "shellumi_logo", ""),
        ] {
            if !query.is_empty() && !settings_keywords(section).contains(&query) {
                continue;
            }
            if !group.is_empty() {
                categories = categories.child(div().pt_3().px_2().child(muted(group)));
            }
            let selected = self.desktop.settings_section == section;
            categories = categories.child(
                AppButton::control(
                    gpui::SharedString::from(format!("setting-section-{section}")),
                    ButtonVariant::Ghost,
                    ButtonSize::Md,
                    selected,
                )
                .w_full()
                .justify_start()
                .px_2()
                .child(crate::ui::icon::render_icon(icon, selected, 20.0))
                .child(div().text_sm().child(section))
                .on_click(cx.listener(move |app, _, _, cx| {
                    if section != "Synchronization" {
                        app.clear_shared_inventory_editor(cx);
                    }
                    app.desktop.settings_section = section;
                    app.desktop.settings_font_menu = false;
                    app.desktop.settings_theme_menu = false;
                    app.desktop.settings_scheme_menu = false;
                    app.desktop.settings_log_level_menu = false;
                    app.desktop.settings_shell_menu = false;
                    app.desktop.about_license_menu = false;
                    cx.notify();
                })),
            );
        }
        let prefs = &self.desktop.preferences;
        let stack_controls = self
            .last_window_geometry
            .is_some_and(|(width, _, _)| width < 1100.0)
            || self.inspector_coordinator.is_open();
        let mut content = div()
            .flex_shrink_0()
            .min_w_0()
            .flex()
            .flex_col()
            .w_full()
            .gap_3()
            .px_4()
            .py_3()
            .child(
                div()
                    .flex()
                    .justify_between()
                    .child(heading(self.desktop.settings_section))
                    .when(
                        matches!(
                            self.desktop.settings_section,
                            "General"
                                | "Appearance"
                                | "Terminal"
                                | "Files"
                                | "Connections"
                                | "Security"
                                | "Session Recording"
                                | "Monitoring"
                        ),
                        |header| {
                            header.child(
                                shellumi_ui::components::button::AppButton::new(
                                    "reset-prefs",
                                    "Reset category",
                                    shellumi_ui::components::button::ButtonVariant::Ghost,
                                )
                                .on_click(cx.listener(
                                    |app, _, _, cx| app.change_preference("reset", 0, cx),
                                )),
                            )
                        },
                    ),
            )
            .child(muted(settings_description(self.desktop.settings_section)));
        // Give both columns a definite width. Intrinsic-width flex-wrap rows
        // can collapse read-only text controls and overlap neighboring rows.
        let row = |title: &'static str, description: String, control: gpui::AnyElement| {
            div()
                .w_full()
                .min_w_0()
                .flex_shrink_0()
                .flex()
                .when(stack_controls, |row| row.flex_col().items_start())
                .when(!stack_controls, |row| row.items_center().justify_between())
                .gap_3()
                .p_3()
                .rounded_lg()
                .bg(rgb(MacTheme::SURFACE))
                .border_1()
                .border_color(rgb(MacTheme::SEPARATOR))
                .child(
                    div()
                        .flex_shrink_0()
                        .min_w_0()
                        .when(stack_controls, |column| column.w_full())
                        .when(!stack_controls, |column| column.w(gpui::relative(0.56)))
                        .flex()
                        .flex_col()
                        .gap_1()
                        .child(div().text_sm().font_weight(FontWeight::MEDIUM).child(title))
                        .when(!description.is_empty(), |column| {
                            column.child(muted(description))
                        }),
                )
                .child(
                    div()
                        .flex_shrink_0()
                        .min_w_0()
                        .when(stack_controls, |column| column.w_full())
                        .when(!stack_controls, |column| column.w(gpui::relative(0.40)))
                        .flex()
                        .flex_col()
                        .when(stack_controls, |column| column.items_start())
                        .when(!stack_controls, |column| column.items_end())
                        .child(control),
                )
        };
        match self.desktop.settings_section {
            "Notifications" => {
                content = content.child(row(
                    "Native OS notifications",
                    "Send a test through your operating system. On macOS, use the installed Shellumi.app bundle and check System Settings → Notifications if no banner appears.".into(),
                    button("test-native-notification", "Send test notification").on_click(
                        cx.listener(|app, _, _, cx| app.send_native_notification(
                            "Shellumi test notification".into(),
                            "Native operating system notifications are available.".into(),
                            true, cx,
                        )),
                    ).into_any_element(),
                ));
            }
            "General" => {
                content = content
                    .child(row(
                        "Default startup screen",
                        "Choose what appears when Shellumi opens.".into(),
                        button(
                            "startup-pref",
                            if prefs.startup_overview {
                                "Overview"
                            } else {
                                "Hosts"
                            },
                        )
                        .on_click(
                            cx.listener(|app, _, _, cx| app.change_preference("startup", 0, cx)),
                        )
                        .into_any_element(),
                    ))
                    .child(row(
                        "Local data",
                        self.database.clone().unwrap_or_default(),
                        muted("Local only").into_any_element(),
                    ))
                    .child(row(
                        "Setup Wizard",
                        "Re-open setup for recovery and onboarding. Google Drive is configured independently in Synchronization.".into(),
                        button("run-setup-wizard-settings", "Run Setup Wizard Again")
                            .on_click(cx.listener(|app, _, _, cx| app.open_setup_wizard(cx)))
                            .into_any_element(),
                    ));
                let tray = crate::system_tray::settings(cx);
                let tray_icon = if !tray.icon_supported {
                    muted("Unavailable").into_any_element()
                } else if tray.saving {
                    muted("Saving…").into_any_element()
                } else {
                    button(
                        "tray-show-icon",
                        if tray.preferences.show_icon {
                            "On"
                        } else {
                            "Off"
                        },
                    )
                    .on_click(
                        cx.listener(|_, _, _, cx| crate::system_tray::change_preference(true, cx)),
                    )
                    .into_any_element()
                };
                content = content.child(row(
                    "System tray icon",
                    "Add Show Shellumi and Quit Shellumi to the system tray or menu bar.".into(),
                    tray_icon,
                ));
                if tray.icon_unavailable {
                    content = content.child(row("Tray icon unavailable",
                        "This desktop session did not register a tray icon. Closing windows works as usual.".into(),
                        button("tray-retry", "Retry").on_click(cx.listener(|_, _, _, cx| crate::system_tray::retry(cx)))
                            .into_any_element()));
                }
                let keep_running = if tray.hide_supported
                    && tray.preferences.show_icon
                    && !tray.icon_unavailable
                    && !tray.saving
                {
                    button(
                        "tray-keep-running",
                        if tray.preferences.keep_running {
                            "On"
                        } else {
                            "Off"
                        },
                    )
                    .on_click(
                        cx.listener(|_, _, _, cx| crate::system_tray::change_preference(false, cx)),
                    )
                    .into_any_element()
                } else {
                    muted(if tray.hide_supported {
                        "Requires the tray icon"
                    } else {
                        "Unavailable on this platform"
                    })
                    .into_any_element()
                };
                content = content.child(row("Keep running when the last window closes",
                    "Hide the last window without closing its sessions or drafts. Use the tray menu to show it again or quit.".into(),
                    keep_running));
            }
            "Appearance" => {
                content = content
                    .child(row(
                        "Interface text size",
                        "Adjust the desktop interface font size.".into(),
                        self.preference_stepper("ui", prefs.ui_font_size.to_string(), 1, cx)
                            .into_any_element(),
                    ))
                    .child(row(
                        "Color scheme",
                        "Changes application colors across every window. The terminal palette is independent.".into(),
                        self.app_scheme_picker(cx).into_any_element(),
                    ))
                    .child(row(
                        "Interface animations",
                        "Use subtle transitions in menus, panels, and status indicators. Turn off to reduce motion.".into(),
                        button("interface-animations-toggle", if prefs.animations_enabled {
                            "On"
                        } else {
                            "Off"
                        }).on_click(cx.listener(|app, _, _, cx| {
                            app.change_preference("animations", 0, cx);
                        })).into_any_element(),
                    ));
            }
            "Terminal" => {
                let palette = crate::terminal_theme::Palette::from(prefs.terminal_theme);
                content = content
                    .child(row(
                        "Default local shell",
                        "Applies to new local terminals, splits and restored workspaces. Automatic prefers PowerShell on Windows and the login shell on macOS/Linux.".into(),
                        self.local_shell_profile_picker(cx).into_any_element(),
                    ))
                    .child(row(
                        "Terminal theme",
                        "Choose a terminal palette independently of the application appearance.".into(),
                        self.terminal_theme_picker(cx).into_any_element(),
                    ))
                    .child(row(
                        "Font family",
                        format!(
                            "Effective font: {}. The same family is used for glyphs and cell geometry.",
                            crate::terminal_fonts::effective(prefs.terminal_font)
                        ),
                        self.terminal_font_picker(cx).into_any_element(),
                    ))
                    .child(
                        div()
                            .font_family(crate::terminal_fonts::effective(prefs.terminal_font))
                            .text_size(px(f32::from(prefs.terminal_font_size)))
                            .bg(gpui::rgb(palette.background))
                            .text_color(gpui::rgb(palette.foreground))
                            .rounded_md()
                            .p_3()
                            .child("admin@server:~$  ls -la  \u{e0b0} \u{f07b}  0123456789")
                            .child(div().flex().gap_1().children(palette.ansi.map(|color| {
                                div().size(px(14.0)).rounded_sm().bg(gpui::rgb(color))
                            }))),
                    )
                    .child(row(
                        "Line height",
                        "Vertical spacing as a percentage of font size.".into(),
                        self.preference_stepper(
                            "line_height",
                            format!("{}%", prefs.terminal_line_height_percent),
                            5,
                            cx,
                        )
                        .into_any_element(),
                    ))
                    .child(row(
                        "Font size",
                        "Applies to terminal text; SSH and local shell use the same setting."
                            .into(),
                        self.preference_stepper(
                            "font",
                            prefs.terminal_font_size.to_string(),
                            1,
                            cx,
                        )
                        .into_any_element(),
                    ))
                    .child(row(
                        "Scrollback lines",
                        "Maximum retained terminal history per pane.".into(),
                        self.preference_stepper(
                            "scrollback",
                            prefs.scrollback_lines.to_string(),
                            1000,
                            cx,
                        )
                        .into_any_element(),
                    ))
                    .child(row(
                        "Cursor shape",
                        "Choose block, underline, or beam cursor.".into(),
                        button("cursor-shape-pref", prefs.cursor_shape.clone())
                            .on_click(cx.listener(|app, _, _, cx| {
                                app.change_preference("cursor_shape", 0, cx)
                            }))
                            .into_any_element(),
                    ))
                    .child(row(
                        "Cursor blink",
                        "Enable or disable cursor blinking.".into(),
                        button(
                            "cursor-blink-pref",
                            if prefs.cursor_blink { "On" } else { "Off" },
                        )
                        .on_click(cx.listener(|app, _, _, cx| {
                            app.change_preference("cursor_blink", 0, cx)
                        }))
                        .into_any_element(),
                    ))
                    .child(row(
                        "Terminal bell",
                        "Configure audible and visual bell notifications.".into(),
                        div()
                            .flex()
                            .items_center()
                            .gap_2()
                            .child(
                                button("bell-mode-pref", prefs.bell_mode.clone()).on_click(
                                    cx.listener(|app, _, _, cx| {
                                        app.change_preference("bell_mode", 0, cx)
                                    }),
                                ),
                            )
                            .child(self.preference_stepper(
                                "bell_volume",
                                format!("{}%", prefs.bell_volume),
                                10,
                                cx,
                            ))
                            .child(button("bell-preview-btn", "Test").on_click(cx.listener(
                                |app, _, _, _cx| {
                                    let vol = f32::from(app.desktop.preferences.bell_volume) / 100.0;
                                    let _ = app.bell_audio.trigger(0, vol);
                                },
                            )))
                            .into_any_element(),
                    ))
                    .child(row(
                        "Copy on select",
                        "Automatically copy selected terminal text to the clipboard.".into(),
                        button(
                            "copy-on-select-pref",
                            if prefs.copy_on_select { "On" } else { "Off" },
                        )
                        .on_click(cx.listener(|app, _, _, cx| {
                            app.change_preference("copy_on_select", 0, cx)
                        }))
                        .into_any_element(),
                    ))
                    .child(row(
                        "Font ligatures",
                        "Enable programming font ligatures in terminal panes.".into(),
                        button(
                            "font-ligatures-pref",
                            if prefs.font_ligatures { "On" } else { "Off" },
                        )
                        .on_click(cx.listener(|app, _, _, cx| {
                            app.change_preference("font_ligatures", 0, cx)
                        }))
                        .into_any_element(),
                    ));
            }
            SHELL_INTEGRATION_SETTINGS => {
                content = content.child(self.render_shell_integration_settings(cx));
            }
            "Files" => {
                content = content.child(row(
                    "Show hidden files",
                    "Used when opening the local SFTP file browser.".into(),
                    button(
                        "hidden-pref",
                        if prefs.show_hidden_files { "On" } else { "Off" },
                    )
                    .on_click(cx.listener(|app, _, _, cx| app.change_preference("hidden", 0, cx)))
                    .into_any_element(),
                ));
            }
            "Connections" => {
                content = content
                    .child(row(
                        "Authentication",
                        "System OpenSSH uses local SSH configuration, agent and interactive authentication.".into(),
                        muted("OpenSSH").into_any_element(),
                    ))
                    .child(row(
                        "Agent forwarding",
                        "SSH sessions do not forward your authentication agent.".into(),
                        muted("Disabled").into_any_element(),
                    ))
                    .child(row(
                        "Enable legacy SSH algorithms",
                        "Allow supported older SSHv2 algorithms for trusted network equipment. Modern algorithms remain preferred; host-key verification stays enabled.".into(),
                        button(
                            "legacy-ssh-pref",
                            if prefs.allow_legacy_ssh_algorithms { "On" } else { "Off" },
                        )
                        .on_click(cx.listener(|app, _, _, cx| {
                            app.change_preference("legacy_ssh", 0, cx)
                        }))
                        .into_any_element(),
                    ))
                    .child(row(
                        "Enable SSHv1 (Plink)",
                        "Insecure legacy protocol. Requires Plink installed on PATH. Adds an explicit SSHv1 action to SSH hosts; never downgrades automatically. Manual authentication only.".into(),
                        button(
                            "ssh-v1-pref",
                            if prefs.allow_ssh_v1 { "On" } else { "Off" },
                        )
                        .on_click(cx.listener(|app, _, _, cx| {
                            app.change_preference("ssh_v1", 0, cx)
                        }))
                        .into_any_element(),
                    ))
                    .child(muted("Connection-specific options remain in the host inspector."));
            }
            "Security" => {
                content = content
                    .child(row(
                        "SSH host-key verification",
                        "Unknown servers require an explicit decision. Changed keys are rejected.".into(),
                        muted("Required").into_any_element(),
                    ))
                    .child(row(
                        "OSC 52 clipboard policy",
                        "Controls remote escape-sequence clipboard writes (reads are always denied)."
                            .into(),
                        button("osc52-pref", prefs.osc52_policy.clone()).on_click(cx.listener(
                            |app, _, _, cx| app.change_preference("osc52", 0, cx),
                        ))
                        .into_any_element(),
                    ));
            }
            "Monitoring" => {
                content = content
                    .child(row(
                        "Automatic host logos",
                        "Identify supported systems only after opening a saved SSH terminal. A manual logo in the Host inspector always wins.".into(),
                        button("monitor-host-logos-pref", if prefs.host_logo_detection_enabled { "On" } else { "Off" })
                            .on_click(cx.listener(|app, _, _, cx| app.change_preference("monitor_host_logos", 0, cx)))
                            .into_any_element(),
                    ))
                    .child(row(
                        "Terminal resources (Experimental)",
                        "Show compact line graphs for Linux and macOS SSH hosts. Cisco IOS and IOS XE are not monitored for now. Off by default.".into(),
                        button("monitor-terminal-pref", if prefs.terminal_resources_enabled { "On" } else { "Off" })
                            .on_click(cx.listener(|app, _, _, cx| app.change_preference("monitor_terminal", 0, cx)))
                            .into_any_element(),
                    ))
                    .child(row(
                        "Resource graph opacity",
                        "Dim the graphs when idle. Hover over a pane’s graphs to see them at full opacity.".into(),
                        self.preference_stepper("monitor_terminal_opacity", format!("{}%", prefs.terminal_resources_opacity_percent), 5, cx)
                            .into_any_element(),
                    ))
                    .child(row(
                        "Resource sample interval",
                        "Time between samples, from 5 seconds to 5 minutes.".into(),
                        self.preference_stepper("monitor_terminal_seconds", format!("{} s", prefs.terminal_resources_seconds), 1, cx)
                            .into_any_element(),
                    ))
                    .child(row(
                        "Host reachability (ICMP)",
                        "Frame the host logo with the latest direct ping result. A green double heartbeat repeats while the latest ping is a reply. No reply does not mean offline.".into(),
                        button("monitor-host-pref", if prefs.host_reachability_enabled { "On" } else { "Off" })
                            .on_click(cx.listener(|app, _, _, cx| app.change_preference("monitor_hosts", 0, cx)))
                            .into_any_element(),
                    ))
                    .child(row(
                        "Reachability interval",
                        "Time between checks, from 15 seconds to 10 minutes.".into(),
                        self.preference_stepper("monitor_host_seconds", format!("{} s", prefs.host_reachability_seconds), 5, cx)
                            .into_any_element(),
                    ));
            }
            "Session Recording" => {
                content = content.child(row(
                    "Record input (opt-in)",
                    "Disabled by default. Sensitive credential inputs are still suppressed.".into(),
                    button(
                        "record-input-pref",
                        if prefs.record_input_enabled {
                            "On"
                        } else {
                            "Off"
                        },
                    )
                    .on_click(
                        cx.listener(|app, _, _, cx| app.change_preference("record_input", 0, cx)),
                    )
                    .into_any_element(),
                ));
            }
            "Synchronization" => {
                use shellumi_ui::components::status::{status_indicator, StatusKind};
                let is_remote = self.is_active_vault_remote();
                let drive_enabled = self
                    .drive_consent
                    .as_ref()
                    .filter(|(id, _)| id == &self.active_vault_id)
                    .map(|(_, enabled)| *enabled);
                let automatic_interval = self
                    .desktop
                    .preferences
                    .drive_auto_sync_interval(&self.active_vault_id);
                let status_label = match &self.sync_status {
                    AppSyncStatus::LocalOnly => match drive_enabled {
                        Some(true) if automatic_interval.is_some() => {
                            "Google Drive enabled · automatic sync".to_string()
                        }
                        Some(true) => "Google Drive enabled · awaiting manual sync".to_string(),
                        Some(false) => "Google Drive disabled".to_string(),
                        None => "Synchronization policy unavailable or loading".to_string(),
                    },
                    AppSyncStatus::Syncing => "Syncing in progress...".to_string(),
                    AppSyncStatus::UpToDate { last_sync_time } => {
                        format!("Up to date (synced at {last_sync_time})")
                    }
                    AppSyncStatus::Conflict { message } => message.clone(),
                    AppSyncStatus::Error(err) => err.clone(),
                };

                let active_vault_summary = self
                    .available_vaults
                    .iter()
                    .find(|v| v.id == self.active_vault_id);

                let server_url_display = active_vault_summary
                    .and_then(|v| v.server_url.as_deref())
                    .unwrap_or("None (Local Vault)");

                content = content
                    .child(heading("Active Vault Synchronization"))
                    .child(row(
                        "Active Vault Scope",
                        format!("{} (ID: {})", self.active_vault, self.active_vault_id),
                        muted(if is_remote { "Remote E2EE" } else { "Personal vault" }).into_any_element(),
                    ))
                    .child(row(
                        "Synchronization Status",
                        status_label,
                        button(
                            "sync-active-vault-btn",
                            if is_remote {
                                "Sync with Shellumi Server"
                            } else if self.drive_sync_in_progress {
                                "Google Drive sync in progress…"
                            } else {
                                "Sync with Google Drive now"
                            },
                        )
                            .on_click(cx.listener(|app, _, _, cx| {
                                if app.is_active_vault_remote() {
                                    app.sync_active_vault(cx);
                                } else {
                                    app.trigger_sync(cx);
                                }
                            }))
                            .into_any_element(),
                    ))
                    .when(is_remote, |content| content
                        .child(heading("Shellumi Server"))
                        .child(muted("Synchronize encrypted team vaults with a self-hosted server.")))
                    .when(is_remote, |content| content.child(row(
                        "Configured Remote Server",
                        server_url_display.to_string(),
                        button("enroll-device-btn", "Enroll Device")
                            .on_click(cx.listener(|app, _, _, cx| {
                                app.enroll_current_device("Desktop Client".into(), cx);
                            }))
                            .into_any_element(),
                    ))
                    .child(row(
                        "Real-time WebSocket Notifications",
                        "Receive live change notifications from the configured server.".into(),
                        muted(match &self.server_ws_status {
                            Some(shellumi_core::server::WsConnectionStatus::Connected) => "Connected",
                            Some(shellumi_core::server::WsConnectionStatus::Connecting) => "Connecting...",
                            Some(shellumi_core::server::WsConnectionStatus::Reconnecting) => "Reconnecting...",
                            _ => "Disconnected / On Demand",
                        }).into_any_element(),
                    ))
                    .child(row(
                        "Team Sharing & RBAC",
                        "Manage member key envelopes, epoch rotations, and collaborative access.".into(),
                        button("open-team-sharing-btn", "Manage Team & Keys")
                            .on_click(cx.listener(|app, _, _, cx| {
                                app.open_team_inspector_mode(
                                    None,
                                    crate::ui::inspector::InspectorMode::View,
                                    cx,
                                );
                            }))
                            .into_any_element(),
                    )))
                    .when(!is_remote, |content| content.child(self.google_drive_settings(cx)));
                if let Some((vault, hosts)) = self.shared_desktop_projection.as_ref() {
                    if is_remote && vault == &self.active_vault_id {
                        content = content.child(heading("Verified shared remote desktops"))
                            .child(muted("RDP uses the verified shared account and requires a trusted server certificate. VNC connections are not enabled."));
                        if hosts.is_empty() {
                            content = content.child(muted(
                                "No supported RDP or VNC password profiles in this vault.",
                            ));
                        }
                        for host in hosts {
                            let path = host.group_path().join(" / ");
                            content = content.child(row(
                                "Shared host",
                                format!(
                                    "{} · {}",
                                    host.name(),
                                    if path.is_empty() { "Ungrouped" } else { &path }
                                ),
                                if host.target().protocol == shellumi_core::ConnectionProtocol::Rdp
                                {
                                    let selected = host.clone();
                                    button(
                                        gpui::SharedString::from(format!(
                                            "shared-rdp-connect-{}",
                                            host.host_id()
                                        )),
                                        "Connect RDP",
                                    )
                                    .on_click(cx.listener(move |app, _, window, cx| {
                                        app.launch_shared_rdp(selected.clone(), window, cx);
                                    }))
                                    .into_any_element()
                                } else {
                                    muted("VNC preview only").into_any_element()
                                },
                            ));
                        }
                    }
                }
                if is_remote {
                    content = content.child(self.render_shared_inventory_editor(cx));
                }
                if !is_remote {
                    let (kind, label) = match drive_enabled {
                        Some(true) => (StatusKind::Online, "Enabled"),
                        Some(false) => (StatusKind::Offline, "Disabled"),
                        None => (StatusKind::Warning, "Unknown · unlock registry or refresh"),
                    };
                    let mut controls = div()
                        .flex()
                        .flex_wrap()
                        .items_center()
                        .gap_2()
                        .child(status_indicator(kind, Some(label)));
                    if let Some(enabled) = drive_enabled {
                        controls = controls.child(
                            button(
                                "toggle-drive-consent",
                                if enabled { "Disable" } else { "Enable" },
                            )
                            .on_click(cx.listener(
                                move |app, _, _, cx| {
                                    app.set_active_vault_drive_opt_in(!enabled, cx);
                                },
                            )),
                        );
                    } else {
                        controls =
                            controls
                                .child(button("refresh-drive-consent", "Refresh").on_click(
                                    cx.listener(|app, _, _, cx| app.load_vault_list(cx)),
                                ));
                    }
                    content = content.child(
                        panel()
                            .flex()
                            .flex_col()
                            .gap_3()
                            .child(heading("Google Drive consent for this vault"))
                            .child(muted("Allows encrypted uploads for this vault only."))
                            .child(controls),
                    );
                    if drive_enabled == Some(true) {
                        use shellumi_storage::desktop::{
                            DRIVE_AUTO_SYNC_DEFAULT_MINUTES, DRIVE_AUTO_SYNC_INTERVALS,
                        };
                        use shellumi_ui::components::{
                            form::toggle_switch,
                            segmented_control::{segment, segmented_group, SegmentSize},
                        };
                        let automatic = automatic_interval.is_some();
                        let toggle =
                            toggle_switch("drive-auto-toggle", automatic, "Automatic sync")
                                .on_click(cx.listener(move |app, _, _, cx| {
                                    app.set_drive_auto_sync(
                                        (!automatic).then_some(DRIVE_AUTO_SYNC_DEFAULT_MINUTES),
                                        cx,
                                    );
                                }));
                        let mut card = panel().flex().flex_col().gap_3().child(toggle)
                            .child(muted("Syncs in the background at startup once this vault is unlocked, then at the selected interval while Shellumi is open. This setting is for this vault on this device."));
                        if let Some(selected) = automatic_interval {
                            let mut segments =
                                segmented_group("drive-auto-interval", SegmentSize::Standard)
                                    .max_w_full();
                            for (index, minutes) in
                                DRIVE_AUTO_SYNC_INTERVALS.into_iter().enumerate()
                            {
                                segments = segments.child(
                                    segment(
                                        ("drive-auto-minutes", usize::from(minutes)),
                                        format!("{minutes} min"),
                                        SegmentSize::Standard,
                                        minutes == selected,
                                        index == 0,
                                        !self.desktop.busy,
                                        &self.desktop.drive_interval_focus[index],
                                    )
                                    .on_click(cx.listener(
                                        move |app, _, _, cx| {
                                            app.set_drive_auto_sync(Some(minutes), cx);
                                        },
                                    )),
                                );
                            }
                            card = card.child(heading("Sync interval")).child(segments);
                        }
                        content = content.child(card);
                    }
                    content = content.child(self.encrypted_backup_controls(cx));
                }
            }
            "Updates" => {
                content = content.child(self.updates_page(cx));
            }
            ABOUT_SETTINGS => {
                content = content.child(self.about_settings(cx));
            }
            "Keyboard Shortcuts" => {
                for (name, key) in [
                    ("Command palette", "Cmd/Ctrl+K"),
                    ("Refresh hosts", "Cmd/Ctrl+R"),
                    ("Paste into terminal", "Cmd+V / Ctrl+Shift+V"),
                    ("Terminal control keys", "Ctrl+A … Ctrl+Z"),
                ] {
                    content = content.child(row(name, "".into(), muted(key).into_any_element()));
                }
            }
            "Diagnostics" => {
                use crate::app_log_level::AppLogLevel;
                use shellumi_ui::components::notice::{notice_card, NoticeKind};
                if let Some(settings) = cx.try_global::<AppLogLevel>() {
                    let status = settings.status();
                    let can_save = settings.can_save();
                    let selected = settings.saved;
                    let saving = settings.saving;
                    let save_failed = settings.save_failed;
                    let control = if can_save {
                        self.log_level_picker(selected, cx).into_any_element()
                    } else {
                        muted(if saving {
                            "Saving…"
                        } else {
                            "Settings folder unavailable"
                        })
                        .into_any_element()
                    };
                    content = content.child(row("Log level", status, control));
                    if save_failed {
                        content = content.child(notice_card(
                            NoticeKind::Error,
                            None,
                            "Couldn't save the log level. Check the Shellumi settings folder and try again.",
                        ));
                    }
                    content = content.child(muted(
                        "Debug and Trace add diagnostic detail. Review logs before sharing, and return to Error when finished.",
                    ));
                }
                content = content
                    .child(
                        button("run-diagnostics-settings", "Run diagnostics")
                            .on_click(cx.listener(|app, _, _, cx| app.open_diagnostics_modal(cx))),
                    )
                    .child(muted("No telemetry. No mandatory account."));
            }
            _ => {}
        }
        let action_bar = div()
            .id("settings-action-bar")
            .flex_shrink_0()
            .flex()
            .items_center()
            .justify_between()
            .px_6()
            .py_3()
            .border_b_1()
            .border_color(rgb(MacTheme::BORDER))
            .child(heading("Settings"))
            .child(
                div()
                    .w(px(240.0))
                    .child(self.desktop.settings_search.clone()),
            );

        let content_scroll = div()
            .id(gpui::SharedString::from(format!(
                "settings-content-scroll-{}",
                self.desktop.settings_section
            )))
            .flex_1()
            .min_h_0()
            .overflow_y_scroll()
            .min_w_0()
            .flex()
            .flex_col()
            .child(content);

        div()
            .flex_1()
            .min_w_0()
            .h_full()
            .flex()
            .flex_col()
            .bg(rgb(MacTheme::CONTENT_BG))
            .child(action_bar)
            .child(
                div()
                    .flex()
                    .flex_1()
                    .min_h_0()
                    .gap_4()
                    .p_4()
                    .child(
                        div()
                            .id("settings-navigation-scroll")
                            .w(px(190.0))
                            .flex_shrink_0()
                            .overflow_y_scroll()
                            .child(categories),
                    )
                    .child(content_scroll),
            )
    }

    fn about_settings(&self, cx: &mut Context<Self>) -> gpui::Div {
        use shellumi_ui::components::form::{combo_box, combo_box_option, combo_box_trigger};
        const LICENSE_PICKER_WIDTH: f32 = 280.0;
        let mut licenses: Vec<(&'static str, &'static str)> = vec![
            ("Shellumi — MIT", include_str!("../../../../LICENSE")),
            (
                "GPUI — Apache 2.0",
                include_str!("../../../../resources/licenses/gpui-APACHE.txt"),
            ),
            (
                "xattr — MIT",
                include_str!("../../../../vendor/xattr/LICENSE-MIT"),
            ),
            (
                "xattr — Apache 2.0",
                include_str!("../../../../vendor/xattr/LICENSE-APACHE"),
            ),
        ];
        licenses.extend_from_slice(crate::terminal_fonts::NOTICES);
        let selected = self.desktop.about_license_index.min(licenses.len() - 1);
        let expanded = self.desktop.about_license_menu;
        let trigger = combo_box_trigger("about-license-trigger", licenses[selected].0, expanded)
            .on_click(cx.listener(|app, _, _, cx| {
                app.desktop.about_license_menu = !app.desktop.about_license_menu;
                cx.notify();
            }));
        let menu = expanded.then(|| {
            let mut menu = div().id("about-license-options").flex().flex_col();
            for (index, (name, _)) in licenses.iter().enumerate() {
                menu = menu.child(
                    combo_box_option(("about-license-option", index), *name, index == selected)
                        .on_click(cx.listener(move |app, _, _, cx| {
                            app.desktop.about_license_index = index;
                            app.desktop.about_license_menu = false;
                            cx.notify();
                        })),
                );
            }
            menu
        });
        let (_, license) = licenses[selected];
        let license_text = div()
            .id(("about-license-text", selected))
            .w_full()
            .min_w_0()
            .max_h(px(240.0))
            .overflow_y_scroll()
            .p_3()
            .rounded_md()
            .bg(rgb(MacTheme::CONTENT_BG))
            .font_family(crate::MONOSPACE_FONT)
            .text_xs()
            .child(license);
        #[cfg(feature = "monitoring-acceptance")]
        let license_text = license_text.track_scroll(&self.desktop.about_license_layout);
        div()
            .w_full()
            .min_w_0()
            .flex()
            .flex_col()
            .gap_3()
            .child(
                panel()
                    .flex()
                    .flex_col()
                    .gap_3()
                    .child(
                        div()
                            .flex()
                            .items_center()
                            .gap_3()
                            .child(div().flex_shrink_0().child(crate::ui::icon::render_icon(
                                "shellumi_logo",
                                false,
                                52.0,
                            )))
                            .child(
                                div()
                                    .min_w_0()
                                    .flex()
                                    .flex_col()
                                    .gap_1()
                                    .child(heading("Shellumi").text_lg())
                                    .child(muted("Open-source remote infrastructure manager"))
                                    .child(muted(format!(
                                        "Version {} · Build {} · MIT",
                                        env!("CARGO_PKG_VERSION"),
                                        option_env!("SHELLUMI_GIT_SHA").unwrap_or("unknown"),
                                    ))),
                            ),
                    )
                    .child(
                        div()
                            .flex()
                            .flex_wrap()
                            .gap_2()
                            .child(
                                AppButton::with_icon(
                                    "about-whats-new",
                                    "What's New",
                                    ButtonVariant::Secondary,
                                    ActionIcon::Show,
                                )
                                .on_click(cx.listener(
                                    |app, _, window, cx| {
                                        app.desktop.whats_new_return_page = "About";
                                        app.navigate_page("What's New", Some(window), cx);
                                    },
                                )),
                            )
                            .child(
                                AppButton::with_icon(
                                    "about-website",
                                    "Website",
                                    ButtonVariant::Ghost,
                                    ActionIcon::Link,
                                )
                                .on_click(cx.listener(
                                    |_, _, _, cx| {
                                        cx.open_url("https://mjkhaani.github.io/Shellumi/");
                                    },
                                )),
                            )
                            .child(
                                AppButton::with_icon(
                                    "about-repository",
                                    "Source code",
                                    ButtonVariant::Ghost,
                                    ActionIcon::Terminal,
                                )
                                .on_click(cx.listener(
                                    |_, _, _, cx| {
                                        cx.open_url("https://github.com/MJKhaani/Shellumi");
                                    },
                                )),
                            ),
                    ),
            )
            .child(
                panel()
                    .flex()
                    .flex_col()
                    .gap_3()
                    .child(heading("Licenses and notices"))
                    .child(muted(
                        "Read the application license and credits for bundled libraries and fonts.",
                    ))
                    .child(
                        div()
                            .flex()
                            .flex_wrap()
                            .items_start()
                            .gap_2()
                            .child(
                                div()
                                    .w(px(LICENSE_PICKER_WIDTH))
                                    .max_w_full()
                                    .child(combo_box(trigger, menu, LICENSE_PICKER_WIDTH)),
                            )
                            .child(
                                AppButton::new(
                                    "about-copy-license",
                                    "Copy license",
                                    ButtonVariant::Secondary,
                                )
                                .on_click(move |_, _, cx| {
                                    cx.write_to_clipboard(gpui::ClipboardItem::new_string(
                                        license.to_owned(),
                                    ));
                                }),
                            ),
                    )
                    .child(license_text),
            )
    }

    fn updates_page(&self, cx: &mut Context<Self>) -> gpui::Div {
        let mut body = panel()
            .flex()
            .flex_col()
            .gap_3()
            .p_4()
            .child(muted(format!(
                "Installed version: {}",
                env!("CARGO_PKG_VERSION")
            )))
            .child(muted(
                "Choose a release channel and optionally check once per application launch.",
            ))
            .child(
                button(
                    "updates-update-channel",
                    self.desktop.preferences.update_channel.label(),
                )
                .on_click(cx.listener(|app, _, _, cx| {
                    app.change_preference("update_channel", 0, cx);
                })),
            )
            .child(
                button(
                    "updates-auto-update",
                    if self.desktop.preferences.automatic_update_check {
                        "Startup update checks: On"
                    } else {
                        "Startup update checks: Off"
                    },
                )
                .on_click(cx.listener(|app, _, _, cx| {
                    app.change_preference("automatic_update_check", 0, cx);
                })),
            )
            .child(
                button("updates-check-updates", "Check for updates")
                    .on_click(cx.listener(|app, _, _, cx| app.check_application_update(cx))),
            );
        if self.desktop.update_checking {
            body = body.child(muted("Checking for updates…"));
        }
        if let Some(result) = &self.desktop.update_result {
            match result {
                Ok(Some(update)) => {
                    let url = update.release_url.clone();
                    body = body
                        .child(muted(format!("Version {} is available.", update.version)))
                        .child(
                            button("updates-open-release", "Open official release")
                                .on_click(cx.listener(move |_, _, _, cx| cx.open_url(&url))),
                        );
                    if shellumi_core::update::pinned_update_key().is_some() {
                        let update = update.clone();
                        body = body.child(
                            button("updates-download-update", "Download verified update").on_click(
                                cx.listener(move |app, _, _, cx| {
                                    if app.desktop.update_downloading
                                        || app.desktop.update_checking
                                        || app.desktop.update_opening
                                    {
                                        return;
                                    }
                                    app.desktop.update_downloading = true;
                                    app.desktop.update_staged = None;
                                    cx.notify();
                                    let update = update.clone();
                                    let task = cx.background_executor().spawn(async move {
                                        let root =
                                            crate::data_path::default_data_dir()?.join("updates");
                                        shellumi_core::update::stage_verified_update(&update, &root)
                                    });
                                    cx.spawn(async move |app, cx| {
                                        let result = task.await;
                                        let _ = app.update(cx, |app, cx| {
                                            app.desktop.update_downloading = false;
                                            app.desktop.update_staged = Some(result);
                                            cx.notify();
                                        });
                                    })
                                    .detach();
                                }),
                            ),
                        );
                    } else {
                        body = body.child(muted(
                            "Signed downloads are unavailable in this build. Use the official release page.",
                        ));
                    }
                }
                Ok(None) => body = body.child(muted("No newer compatible release found.")),
                Err(error) => body = body.child(muted(format!("Update check failed: {error}"))),
            }
        }
        if self.desktop.update_downloading {
            body = body.child(muted("Downloading and verifying the signed update…"));
        }
        if let Some(result) = &self.desktop.update_staged {
            body = match result {
                Ok(path) => body
                    .child(muted(
                        "Package verified. Close active sessions before manual installation.",
                    ))
                    .child(muted(path.display().to_string()))
                    .child(
                        button("updates-open-update-folder", "Verify again and open folder")
                            .on_click(
                                cx.listener(|app, _, _, cx| app.open_verified_update_folder(cx)),
                            ),
                    ),
                Err(error) => body.child(muted(format!("Update download failed: {error}"))),
            };
        }
        #[cfg(target_os = "windows")]
        if self.desktop.update_install_scheduled {
            body = body.child(muted(
                "Update prepared. Save your work, close every Shellumi window, and quit within ten minutes. The new portable installation will launch separately.",
            ));
        } else if crate::desktop_update::enabled()
            && matches!(&self.desktop.update_staged, Some(Ok(_)))
        {
            body = body
                .child(muted("Experimental: installs side-by-side and retains the old application. Existing shortcuts are not changed."))
                .child(button("updates-install-portable-update", "Install after I quit").on_click(
                    cx.listener(|app, _, _, cx| app.schedule_portable_update(cx)),
                ));
        }
        body
    }

    fn log_level_picker(
        &self,
        selected: crate::app_log_level::LogLevel,
        cx: &mut Context<Self>,
    ) -> gpui::Div {
        use crate::app_log_level::{AppLogLevel, LogLevel};
        use shellumi_ui::components::form::{combo_box, combo_box_option, combo_box_trigger};
        let expanded = self.desktop.settings_log_level_menu;
        let trigger =
            combo_box_trigger("diagnostics-log-level-trigger", selected.label(), expanded)
                .on_click(cx.listener(|app, _, _, cx| {
                    app.desktop.settings_log_level_menu = !app.desktop.settings_log_level_menu;
                    cx.notify();
                }));
        let menu = expanded.then(|| {
            div()
                .id("diagnostics-log-level-options")
                .flex()
                .flex_col()
                .children(LogLevel::ALL.into_iter().enumerate().map(|(index, level)| {
                    combo_box_option(
                        ("diagnostics-log-level-option", index),
                        level.label(),
                        selected == level,
                    )
                    .on_click(cx.listener(move |app, _, _, cx| {
                        app.desktop.settings_log_level_menu = false;
                        cx.notify();
                        AppLogLevel::change(level, cx);
                    }))
                }))
        });
        div()
            .w(px(220.0))
            .max_w_full()
            .child(combo_box(trigger, menu, 220.0))
    }

    fn app_scheme_picker(&self, cx: &mut Context<Self>) -> gpui::Div {
        use shellumi_ui::components::form::{combo_box, combo_box_option, combo_box_trigger};
        use shellumi_ui::theme::AppScheme;
        let selected = AppScheme::current();
        let expanded = self.desktop.settings_scheme_menu;
        let trigger = combo_box_trigger("app-scheme-trigger", selected.label(), expanded).on_click(
            cx.listener(|app, _, _, cx| {
                app.desktop.settings_scheme_menu = !app.desktop.settings_scheme_menu;
                cx.notify();
            }),
        );
        let menu = expanded.then(|| {
            let mut menu = div().id("app-scheme-options").flex().flex_col();
            for (index, scheme) in AppScheme::ALL.into_iter().enumerate() {
                let option = combo_box_option(
                    ("app-scheme-option", index),
                    scheme.label(),
                    selected == scheme,
                )
                .on_click(cx.listener(move |app, _, _, cx| {
                    app.set_app_scheme(scheme, cx);
                }));
                menu = menu.child(option);
            }
            menu
        });
        div()
            .w(px(220.0))
            .max_w_full()
            .child(combo_box(trigger, menu, 240.0))
    }

    fn terminal_theme_picker(&self, cx: &mut Context<Self>) -> gpui::Div {
        use shellumi_ui::components::form::{combo_box, combo_box_option, combo_box_trigger};
        let selected = self.desktop.preferences.terminal_theme;
        let expanded = self.desktop.settings_theme_menu;
        let trigger = combo_box_trigger("terminal-theme-trigger", selected.label(), expanded)
            .on_click(cx.listener(|app, _, _, cx| {
                app.desktop.settings_theme_menu = !app.desktop.settings_theme_menu;
                app.desktop.settings_font_menu = false;
                cx.notify();
            }));
        let menu = expanded.then(|| {
            let mut menu = div().id("terminal-theme-options").flex().flex_col();
            for (index, theme) in TerminalTheme::ALL.into_iter().enumerate() {
                let option = combo_box_option(
                    ("terminal-theme-option", index),
                    theme.label(),
                    selected == theme,
                )
                .on_click(cx.listener(move |app, _, _, cx| app.set_terminal_theme(theme, cx)));
                menu = menu.child(option);
            }
            menu
        });
        div()
            .w(px(220.0))
            .max_w_full()
            .child(combo_box(trigger, menu, 240.0))
    }

    fn local_shell_profile_picker(&self, cx: &mut Context<Self>) -> gpui::Div {
        use shellumi_ui::components::form::{combo_box, combo_box_option, combo_box_trigger};
        let selected = self.desktop.preferences.local_shell.as_str();
        let profiles = shellumi_terminal::TerminalCommand::local_shell_profiles();
        let label = profiles
            .iter()
            .find(|(id, _, _)| *id == selected)
            .map(|(_, label, _)| *label)
            .unwrap_or("Automatic");
        let expanded = self.desktop.settings_shell_menu;
        let trigger = combo_box_trigger("local-shell-trigger", label, expanded).on_click(
            cx.listener(|app, _, _, cx| {
                app.desktop.settings_shell_menu = !app.desktop.settings_shell_menu;
                app.desktop.settings_theme_menu = false;
                app.desktop.settings_font_menu = false;
                cx.notify();
            }),
        );
        let menu = expanded.then(|| {
            let mut menu = div().id("local-shell-options").flex().flex_col();
            for (index, (id, label, _)) in profiles.into_iter().enumerate() {
                menu = menu.child(
                    combo_box_option(("local-shell-option", index), label, id == selected)
                        .on_click(cx.listener(move |app, _, _, cx| {
                            app.desktop.settings_shell_menu = false;
                            app.set_local_shell_profile(id, cx);
                            cx.notify();
                        })),
                );
            }
            menu
        });
        div()
            .w(px(260.0))
            .max_w_full()
            .child(combo_box(trigger, menu, 280.0))
    }

    fn terminal_font_picker(&self, cx: &mut Context<Self>) -> gpui::Div {
        use shellumi_ui::components::form::{combo_box, combo_box_option, combo_box_trigger};
        let selected = self.desktop.preferences.terminal_font;
        let expanded = self.desktop.settings_font_menu;
        let trigger = combo_box_trigger("terminal-font-trigger", selected.label(), expanded)
            .on_click(cx.listener(|app, _, _, cx| {
                app.desktop.settings_font_menu = !app.desktop.settings_font_menu;
                app.desktop.settings_theme_menu = false;
                app.desktop.settings_shell_menu = false;
                cx.notify();
            }));
        let menu = expanded.then(|| {
            let mut menu = div().id("terminal-font-options").flex().flex_col();
            for (index, font) in TerminalFont::ALL.into_iter().enumerate() {
                let available = crate::terminal_fonts::available(font);
                let label = if available {
                    font.label().to_owned()
                } else {
                    format!("{} (unavailable)", font.label())
                };
                let option =
                    combo_box_option(("terminal-font-option", index), label, selected == font);
                menu = if available {
                    menu.child(option.on_click(cx.listener(move |app, _, _, cx| {
                        app.set_terminal_font(font, cx);
                    })))
                } else {
                    menu.child(option)
                };
            }
            menu
        });
        div()
            .w(px(260.0))
            .max_w_full()
            .child(combo_box(trigger, menu, 300.0))
    }

    pub(super) fn preference_stepper(
        &self,
        key: &'static str,
        value: String,
        step: i32,
        cx: &mut Context<Self>,
    ) -> gpui::Div {
        div()
            .flex()
            .items_center()
            .gap_1()
            .p_1()
            .rounded_md()
            .border_1()
            .border_color(rgb(MacTheme::BORDER))
            .child(
                button(gpui::SharedString::from(format!("pref-minus-{key}")), "−").on_click(
                    cx.listener(move |app, _, _, cx| app.change_preference(key, -step, cx)),
                ),
            )
            .child(
                div()
                    .min_w(px(42.0))
                    .flex()
                    .justify_center()
                    .text_sm()
                    .child(value),
            )
            .child(
                button(gpui::SharedString::from(format!("pref-plus-{key}")), "+").on_click(
                    cx.listener(move |app, _, _, cx| app.change_preference(key, step, cx)),
                ),
            )
    }
}

fn settings_description(section: &str) -> &'static str {
    match section {
        SHELL_INTEGRATION_SETTINGS => "Set up prompt detection and optional shell features.",
        ABOUT_SETTINGS => "Build information, release notes, and open-source credits.",
        _ => "Application preferences are device-local. Security, recording consent and synchronization policy remain vault-specific.",
    }
}

fn settings_keywords(section: &str) -> &'static str {
    match section {
        "Notifications" => "notifications native os test alerts permissions",
        "General" => "general startup overview hosts local data setup wizard tray icon background keep running",
        "Appearance" => "appearance interface ui font size color scheme theme animations reduce motion",
        "Terminal" => "terminal theme dracula nord solarized font family nerd font jetbrains fira hack ligatures line height scrollback cursor blink bell volume copy selection",
        SHELL_INTEGRATION_SETTINGS => "shell integration autocomplete hooks bash zsh fish osc 133 osc133 prompt directory cwd password",
        "Connections" => "connections ssh sshv1 plink legacy algorithms cisco rdp vnc mosh telnet serial open ssh agent forwarding protocol",
        "Files" => "files sftp hidden files browser",
        "Security" => "security privacy host key verification osc 52 clipboard",
        "Session Recording" => "session recording record keyboard input logs",
        "Monitoring" => "cpu ram memory network graphs resource monitoring ping icmp host reachability interval logo operating system detection",
        "Synchronization" => "synchronization google drive oauth shellumi server websocket vault sharing",
        "Keyboard Shortcuts" => "keyboard shortcuts command palette refresh hosts paste terminal control",
        "Updates" => "updates software release stable preview download install startup check",
        "Diagnostics" => "diagnostics log level logs error warn info debug trace report",
        ABOUT_SETTINGS => "about shellumi version build licenses notices credits website source code what's new release notes",
        _ => "",
    }
}
