//! Main application rendering.
use super::*;
use shellumi_ui::components::button::{AppButton, ButtonSize, ButtonVariant};

impl Render for Shellumi {
    fn render(&mut self, window: &mut Window, cx: &mut Context<Self>) -> impl IntoElement {
        shellumi_ui::theme::AppScheme::set_system_light(matches!(
            cx.window_appearance(),
            gpui::WindowAppearance::Light | gpui::WindowAppearance::VibrantLight
        ));
        let viewport = window.viewport_size();
        let scale = window.scale_factor();
        let window_geom = (f32::from(viewport.width), f32::from(viewport.height), scale);
        if self.last_window_geometry != Some(window_geom) {
            self.last_window_geometry = Some(window_geom);
            self.measured_workspace_width = None;
            self.invalidate_layout();
        }
        self.clear_out_of_scope_invite();
        if self
            .pending_terminal_split
            .as_ref()
            .is_some_and(|request| !self.terminal_split_is_current(request))
        {
            self.pending_terminal_split = None;
        }
        if let Some(action) = self.pending_window_action.take() {
            match action {
                PendingWindowAction::CloseTab(tab_id) => {
                    self.close_tab(tab_id, window, cx);
                }
                PendingWindowAction::CloseWindow => {
                    self.inspector_coordinator.close();
                    self.close_all_winrm_tabs(cx);
                    self.approved_close_once = true;
                    window.remove_window();
                }
                PendingWindowAction::QuitApp => {
                    cx.defer(crate::system_tray::request_quit);
                }
            }
        }

        let mut root = div()
            .id("shellumi-root")
            .track_focus(&self.focus)
            .size_full()
            .overflow_hidden()
            .flex()
            .flex_col()
            .bg(rgb(MacTheme::CONTENT_BG))
            .text_color(rgb(MacTheme::TEXT_PRIMARY))
            .text_size(px(self.desktop.preferences.ui_font_size as f32))
            .on_key_down(cx.listener(Self::handle_palette_key_down))
            .on_action(cx.listener(|app, _: &RefreshHosts, _, cx| app.load_hosts(cx)))
            .on_action(cx.listener(|app, _: &ToggleCommandPalette, window, cx| {
                app.toggle_command_palette(window, cx);
            }))
            .on_action(cx.listener(|app, _: &NewTab, window, cx| {
                app.open_local_terminal(window, cx);
            }))
            .on_action(cx.listener(|app, _: &OpenLocalTerminal, window, cx| {
                app.open_local_terminal(window, cx);
            }))
            .on_action(cx.listener(|app, _: &CloseTab, window, cx| {
                app.close_active_tab(window, cx);
            }))
            .on_action(cx.listener(|app, _: &NextTab, window, cx| {
                app.next_tab(window, cx);
            }))
            .on_action(cx.listener(|app, _: &PrevTab, window, cx| {
                app.prev_tab(window, cx);
            }))
            .on_action(cx.listener(|app, _: &SelectTab1, window, cx| {
                app.switch_to_tab(0, window, cx);
            }))
            .on_action(cx.listener(|app, _: &SelectTab2, window, cx| {
                app.switch_to_tab(1, window, cx);
            }))
            .on_action(cx.listener(|app, _: &SelectTab3, window, cx| {
                app.switch_to_tab(2, window, cx);
            }))
            .on_action(cx.listener(|app, _: &SelectTab4, window, cx| {
                app.switch_to_tab(3, window, cx);
            }))
            .on_action(cx.listener(|app, _: &SelectTab5, window, cx| {
                app.switch_to_tab(4, window, cx);
            }))
            .on_action(cx.listener(|app, _: &SelectTab6, window, cx| {
                app.switch_to_tab(5, window, cx);
            }))
            .on_action(cx.listener(|app, _: &SelectTab7, window, cx| {
                app.switch_to_tab(6, window, cx);
            }))
            .on_action(cx.listener(|app, _: &SelectTab8, window, cx| {
                app.switch_to_tab(7, window, cx);
            }))
            .on_action(cx.listener(|app, _: &SelectTab9, window, cx| {
                app.switch_to_tab(8, window, cx);
            }))
            .on_action(cx.listener(|app, _: &SplitVertical, window, cx| {
                app.split_pane(SplitDirection::Vertical, window, cx);
            }))
            .on_action(cx.listener(|app, _: &SplitHorizontal, window, cx| {
                app.split_pane(SplitDirection::Horizontal, window, cx);
            }))
            .on_action(cx.listener(|app, _: &FocusNextPane, _, cx| {
                app.focus_next_pane(cx);
            }))
            .on_action(cx.listener(|app, _: &FocusPrevPane, _, cx| {
                app.focus_prev_pane(cx);
            }))
            .on_action(cx.listener(|app, _: &ClosePane, window, cx| {
                app.close_active_pane(window, cx);
            }))
            .on_action(cx.listener(|app, _: &ToggleFocusMode, _, cx| {
                app.toggle_focus_mode(cx);
            }))
            .on_action(cx.listener(|app, _: &ToggleBroadcast, _, cx| {
                app.toggle_broadcast_mode(cx);
            }))
            .on_action(cx.listener(|app, _: &ToggleSnippets, _, cx| {
                app.snippets_panel_open = !app.snippets_panel_open;
                cx.notify();
            }))
            .on_action(cx.listener(|app, _: &FindInTerminal, _, cx| {
                app.trigger_find_in_terminal(cx);
            }))
            .on_action(cx.listener(|app, _: &ZoomIn, _, cx| {
                app.desktop.preferences.terminal_font_size =
                    (app.desktop.preferences.terminal_font_size + 1).min(24);
                cx.notify();
            }))
            .on_action(cx.listener(|app, _: &ZoomOut, _, cx| {
                app.desktop.preferences.terminal_font_size =
                    (app.desktop.preferences.terminal_font_size.saturating_sub(1)).max(10);
                cx.notify();
            }))
            .on_action(cx.listener(|app, _: &ResetZoom, _, cx| {
                app.desktop.preferences.terminal_font_size = 14;
                cx.notify();
            }))
            .on_action(cx.listener(|app, _: &QuickConnect, window, cx| {
                app.trigger_quick_connect(window, cx);
            }))
            .on_action(cx.listener(|app, _: &NewHost, _, cx| {
                app.inspector_new_host(cx);
            }))
            .on_action(cx.listener(|app, _: &OpenVaultInNewWindow, _, cx| {
                app.open_vault_in_new_window(
                    app.active_vault_id.clone(),
                    app.active_vault.clone(),
                    cx,
                );
            }))
            .on_action(cx.listener(|app, _: &ReconnectSession, window, cx| {
                app.reconnect_active_session(window, cx);
            }))
            .on_action(cx.listener(|app, _: &ToggleSidebar, _, cx| {
                app.sidebar_visible = !app.sidebar_visible;
                cx.notify();
            }))
            .on_action(cx.listener(|app, _: &GoToHosts, window, cx| {
                app.page = None;
                app.select_tab(None, window, cx);
            }))
            .on_action(cx.listener(|app, _: &GoToOverview, _, cx| {
                app.page = Some("Overview");
                cx.notify();
            }))
            .on_action(cx.listener(|app, _: &GoToWorkspaces, _, cx| {
                app.page = Some("Workspaces");
                cx.notify();
            }))
            .on_action(cx.listener(|app, _: &GoToSftp, _, cx| {
                app.page = Some("SFTP Files");
                cx.notify();
            }))
            .on_action(cx.listener(|app, _: &GoToKeychain, _, cx| {
                app.page = Some("Keychain");
                app.load_identities(cx);
                cx.notify();
            }))
            .on_action(cx.listener(|app, _: &GoToPortForwarding, _, cx| {
                app.page = Some("Port Forwarding");
                cx.notify();
            }))
            .on_action(cx.listener(|app, _: &OpenSettings, _, cx| {
                app.page = Some("Settings");
                cx.notify();
            }))
            .on_action(cx.listener(|app, _: &ToggleSidebarCollapse, _, cx| {
                app.toggle_sidebar_collapsed(cx);
            }))
            .on_action(cx.listener(|_, _: &Quit, _, cx| {
                cx.stop_propagation();
                cx.defer(crate::system_tray::request_quit);
            }))
            .on_action(cx.listener(|app, _: &AboutApp, window, cx| {
                app.navigate_page("About", Some(window), cx);
            }))
            .on_action(cx.listener(|app, _: &OpenVaultsMenu, _, cx| {
                app.vault_dropdown_open = true;
                cx.notify();
            }))
            .on_action(cx.listener(|app, _: &OpenSftpMenu, window, cx| {
                app.navigate_page("SFTP Files", Some(window), cx);
            }))
            .on_action(cx.listener(|app, _: &OpenSettingsMenu, window, cx| {
                app.navigate_page("Settings", Some(window), cx);
            }))
            .on_action(cx.listener(|app, _: &OpenShortcutsHelp, window, cx| {
                app.navigate_page("Settings", Some(window), cx);
            }))
            .on_action(cx.listener(|app, _: &RunSetupWizard, _, cx| {
                app.open_setup_wizard(cx);
            }));

        // Do not render Hosts before the startup preference has been read.
        if !self.startup_view_resolved && matches!(&self.hosts, HostState::Loading) {
            return root.child(
                div()
                    .flex_1()
                    .flex()
                    .items_center()
                    .justify_center()
                    .text_color(rgb(MacTheme::TEXT_SECONDARY))
                    .child("Opening vault…"),
            );
        }

        root = root.child(self.render_unified_top_bar(window, cx));
        self.refresh_notice_timeout(cx);
        self.sync_terminal_resources(cx);

        if let Some(page) = self.page {
            let body = self.render_desktop_page(page, cx);
            let replay_canvas = page == "Session Logs"
                && self
                    .session_replay_modal
                    .as_ref()
                    .is_some_and(|state| state.active_tab == SessionReplayTab::ReplayPlayer);
            let body = self.inventory_route_entrance(body, page, replay_canvas);
            let mut container = div().flex().flex_1().min_h_0().overflow_hidden();
            let show_sidebar = self.sidebar_visible && page != "SFTP Files";
            if show_sidebar {
                container = container.child(self.workspace_sidebar(page, cx));
            }
            if self.inspector_coordinator.is_open() && page != "Hosts" {
                let workspace = self.compose_workspace_with_inspector(body, window, cx);
                container = container.child(workspace);
            } else {
                container = container.child(self.workspace_with_notice(body, cx));
            }
            let mut result = root.child(container);
            if let Some(dropdown) = self.render_vault_dropdown_overlay(window, cx) {
                result = result.child(dropdown);
            }
            if let Some(overflow) = self.render_tab_overflow_popover(window, cx) {
                result = result.child(overflow);
            }
            if let Some(guard) = self.render_unsaved_changes_guard(cx) {
                result = result.child(guard);
            }
            if let Some(confirm) = self.render_delete_confirm_dialog(cx) {
                result = result.child(confirm);
            }
            return self.desktop_overlays(result, cx);
        }

        if let Some(active_idx) = self.active_tab_idx {
            if let Some(tab) = self.tabs.get(active_idx) {
                if let Some(winrm) = &tab.winrm {
                    winrm.view.update(cx, |view, cx| {
                        view.apply_terminal_preferences(&self.desktop.preferences, cx);
                    });
                    let view = winrm.view.clone().into_any_element();
                    let workspace = if self.inspector_coordinator.is_open() {
                        self.compose_workspace_with_inspector(view, window, cx)
                    } else {
                        self.workspace_with_notice(view, cx)
                    };
                    let mut row = div().flex().flex_1().min_h_0();
                    if self.sidebar_visible {
                        row = row.child(self.workspace_sidebar("Terminal", cx));
                    }
                    return self.session_overlays(root.child(row.child(workspace)), window, cx);
                }
                let available_width = f32::from(window.viewport_size().width)
                    - if self.sidebar_visible {
                        if self.sidebar_collapsed {
                            56.0
                        } else {
                            MacTheme::SIDEBAR_WIDTH
                        }
                    } else {
                        0.0
                    }
                    - if self.inspector_coordinator.is_open() {
                        self.active_inspector_width().unwrap_or(0.0)
                    } else {
                        0.0
                    };
                let compact_toolbar = available_width < 1050.0;
                let is_sftp = tab.kind == SessionKind::Sftp;
                let is_sftp_dual_pane = is_sftp
                    && tab
                        .sftp_state
                        .as_ref()
                        .map(|s| s.mode == SftpTabMode::DualPane)
                        .unwrap_or(false);

                let header_title = match tab.kind {
                    SessionKind::Ssh => format!("SSH · {}", tab.name),
                    SessionKind::Mosh => format!("Mosh · {}", tab.name),
                    SessionKind::Telnet => format!("⚠️ Telnet · {}", tab.name),
                    SessionKind::Serial => format!("Serial · {}", tab.name),
                    SessionKind::Local => format!("Local · {}", tab.name),
                    SessionKind::Sftp => format!("SFTP · {}", tab.name),
                    SessionKind::WinRm => format!("WinRM · {}", tab.name),
                    SessionKind::RemoteDesktop => {
                        if tab
                            .remote_desktop_state
                            .as_ref()
                            .is_some_and(|r| r.protocol == RemoteDesktopProtocol::Vnc)
                        {
                            format!("VNC Remote Desktop · {}", tab.name)
                        } else {
                            format!("RDP Remote Desktop · {}", tab.name)
                        }
                    }
                };
                let header_subtitle = match tab.kind {
                    SessionKind::Ssh => {
                        "Verify the server fingerprint before accepting an unknown host key."
                    }
                    SessionKind::Mosh => {
                        "Mobile Shell roaming UDP connection with local echo prediction."
                    }
                    SessionKind::Telnet => {
                        "⚠️ UNENCRYPTED PROTOCOL: Passwords and session data are transmitted in cleartext over the network."
                    }
                    SessionKind::Serial => {
                        "Physical serial line / UART connection."
                    }
                    SessionKind::Local => "Local shell session.",
                    SessionKind::WinRm => "Remote Windows PowerShell over verified HTTPS.",
                    SessionKind::Sftp => {
                        if is_sftp_dual_pane {
                            "Dual-pane graphical SFTP file manager. Select files to transfer or navigate directories."
                        } else {
                            "Secure File Transfer session. Use standard SFTP commands (ls, get, put, cd, pwd, help)."
                        }
                    }
                    SessionKind::RemoteDesktop => {
                        "Interactive graphical remote desktop session (RFB / MS-RDPBCGR)."
                    }
                };

                let mut body = div()
                    .id("terminal-view")
                    .min_h_0()
                    .overflow_hidden()
                    .on_action(cx.listener(|app, _: &ToggleCommandPalette, window, cx| {
                        app.toggle_command_palette(window, cx);
                    }))
                    // Remote desktop owns its own focus node and keyboard input.
                    .when(tab.kind != SessionKind::RemoteDesktop, |body| {
                        body.track_focus(&self.focus)
                            .on_key_down(cx.listener(Self::terminal_input))
                    })
                    .flex_1()
                    .min_w_0()
                    .flex()
                    .flex_col()
                    .gap_3()
                    .when(tab.kind != SessionKind::RemoteDesktop, |body| body.p_6());
                if tab.kind != SessionKind::RemoteDesktop {
                    body = body.child(
                        div()
                            .flex()
                            .items_center()
                            .justify_between()
                            .flex_wrap()
                            .gap_2()
                            .child(
                                div()
                                    .flex_1()
                                    .min_w_0()
                                    .flex()
                                    .flex_col()
                                    .gap_1()
                                    .child(div().text_2xl().truncate().child(header_title))
                                    .child(
                                        div()
                                            .text_color(rgb(MacTheme::TEXT_SECONDARY))
                                            .child(header_subtitle),
                                    ),
                            )
                            .child({
                                let mut actions_bar =
                                    div().flex().flex_wrap().items_center().gap_2();

                                if tab.kind == SessionKind::Telnet {
                                    actions_bar = actions_bar.child(
                                        div()
                                            .id("telnet-warning-pill")
                                            .px_3()
                                            .py_1p5()
                                            .rounded_md()
                                            .bg(rgb(0x4a1818))
                                            .text_color(rgb(MacTheme::DANGER))
                                            .text_xs()
                                            .font_weight(FontWeight::BOLD)
                                            .child("⚠️ UNENCRYPTED TELNET"),
                                    );
                                }

                                if is_sftp {
                                    let mode_label = if is_sftp_dual_pane {
                                        "⌨ Terminal Mode"
                                    } else {
                                        "📂 Dual-Pane Mode"
                                    };
                                    actions_bar = actions_bar.child(
                                        div()
                                            .id("sftp-toggle-mode")
                                            .px_3()
                                            .py_2()
                                            .rounded_md()
                                            .bg(rgb(MacTheme::ACCENT_BLUE))
                                            .text_sm()
                                            .text_color(rgb(0xffffff))
                                            .cursor_pointer()
                                            .on_click(cx.listener(move |app, _, _, cx| {
                                                app.sftp_toggle_mode(active_idx, cx);
                                            }))
                                            .child(mode_label),
                                    );

                                    if is_sftp_dual_pane {
                                        let show_hidden = tab
                                            .sftp_state
                                            .as_ref()
                                            .map(|s| s.show_hidden)
                                            .unwrap_or(false);
                                        let hidden_label = if show_hidden {
                                            "👁 Hide Hidden"
                                        } else {
                                            "👁 Show Hidden"
                                        };
                                        actions_bar = actions_bar.child(
                                            div()
                                                .id("sftp-toggle-hidden")
                                                .px_3()
                                                .py_2()
                                                .rounded_md()
                                                .bg(if show_hidden {
                                                    rgb(MacTheme::SURFACE_HOVER)
                                                } else {
                                                    rgb(MacTheme::INPUT_BG)
                                                })
                                                .text_sm()
                                                .text_color(rgb(MacTheme::TEXT_PRIMARY))
                                                .cursor_pointer()
                                                .on_click(cx.listener(move |app, _, _, cx| {
                                                    app.sftp_toggle_hidden(active_idx, cx);
                                                }))
                                                .child(hidden_label),
                                        );
                                        actions_bar = actions_bar.child(
                                            div()
                                                .id("sftp-refresh")
                                                .px_3()
                                                .py_2()
                                                .rounded_md()
                                                .bg(rgb(MacTheme::INPUT_BG))
                                                .text_sm()
                                                .text_color(rgb(MacTheme::TEXT_PRIMARY))
                                                .cursor_pointer()
                                                .on_click(cx.listener(move |app, _, _, cx| {
                                                    app.sftp_refresh(active_idx, cx);
                                                }))
                                                .child(
                                                    div()
                                                        .flex()
                                                        .items_center()
                                                        .gap_1p5()
                                                        .child(
                                                            crate::ui::icon::Icon::new(
                                                                crate::ui::icon::IconName::Refresh,
                                                            )
                                                            .size(14.0),
                                                        )
                                                        .child("Refresh"),
                                                ),
                                        );
                                    }
                                }

                                if !is_sftp && tab.kind != SessionKind::RemoteDesktop {
                                    use crate::ui::icon::{Icon, IconName};
                                    actions_bar = actions_bar
                                        .child(
                                            AppButton::responsive_toolbar(
                                                "split-vertical",
                                                Icon::new(IconName::SplitView).size(18.0),
                                                "Split vertical",
                                                ButtonVariant::Secondary,
                                                false,
                                                compact_toolbar,
                                            )
                                            .on_click(
                                                cx.listener(|app, _, window, cx| {
                                                    app.split_pane(
                                                        SplitDirection::Vertical,
                                                        window,
                                                        cx,
                                                    )
                                                }),
                                            ),
                                        )
                                        .child(
                                            AppButton::responsive_toolbar(
                                                "split-horizontal",
                                                Icon::new(IconName::GridView).size(18.0),
                                                "Split horizontal",
                                                ButtonVariant::Secondary,
                                                false,
                                                compact_toolbar,
                                            )
                                            .on_click(
                                                cx.listener(|app, _, window, cx| {
                                                    app.split_pane(
                                                        SplitDirection::Horizontal,
                                                        window,
                                                        cx,
                                                    )
                                                }),
                                            ),
                                        )
                                        .when(
                                            tab.panes.get(tab.active_pane_idx).is_some_and(
                                                |pane| pane.kind == SessionKind::Serial,
                                            ),
                                            |toolbar| {
                                                toolbar.child(
                                                    AppButton::responsive_toolbar(
                                                        "reconnect-serial-pane",
                                                        Icon::new(IconName::Reconnect).size(18.0),
                                                        "Reconnect serial",
                                                        ButtonVariant::Secondary,
                                                        false,
                                                        compact_toolbar,
                                                    )
                                                    .on_click(cx.listener(|app, _, window, cx| {
                                                        app.reconnect_active_session(window, cx);
                                                    })),
                                                )
                                            },
                                        )
                                        .when(tab.panes.len() >= 2, |toolbar| {
                                            toolbar.child(
                                                AppButton::responsive_toolbar(
                                                    "save-terminal-workspace",
                                                    Icon::new(IconName::NewWorkspace).size(18.0),
                                                    "Save workspace",
                                                    ButtonVariant::Secondary,
                                                    false,
                                                    compact_toolbar,
                                                )
                                                .on_click(cx.listener(|app, _, _, cx| {
                                                    app.save_current_layout_as_workspace(cx);
                                                })),
                                            )
                                        })
                                        .child(
                                            AppButton::responsive_toolbar(
                                                "toggle-snippets",
                                                Icon::new(IconName::Snippets).size(18.0),
                                                "Snippets",
                                                ButtonVariant::Secondary,
                                                self.snippets_panel_open,
                                                compact_toolbar,
                                            )
                                            .on_click(
                                                cx.listener(|app, _, _, cx| {
                                                    app.snippets_panel_open =
                                                        !app.snippets_panel_open;
                                                    cx.notify();
                                                }),
                                            ),
                                        );

                                    if tab.panes.len() > 1 {
                                        let is_on = self.broadcast_manager.is_enabled();
                                        let total = tab.panes.len();
                                        let count = total.saturating_sub(
                                            tab.panes
                                                .iter()
                                                .filter(|pane| {
                                                    self.broadcast_manager.is_pane_excluded(pane.id)
                                                })
                                                .count(),
                                        );
                                        actions_bar =
                                            actions_bar.child(
                                                AppButton::responsive_toolbar(
                                                    "toggle-broadcast-input",
                                                    Icon::new(IconName::RemoteKeyboard).size(18.0),
                                                    if is_on {
                                                        format!("Broadcast ON ({count}/{total})")
                                                    } else {
                                                        "Broadcast off".to_string()
                                                    },
                                                    if is_on {
                                                        ButtonVariant::Danger
                                                    } else {
                                                        ButtonVariant::Secondary
                                                    },
                                                    is_on,
                                                    compact_toolbar,
                                                )
                                                .on_click(cx.listener(|app, _, _, cx| {
                                                    app.toggle_broadcast_mode(cx);
                                                })),
                                            );
                                    }
                                }

                                actions_bar
                            }),
                    );
                }

                if let Some(multiplayer) = &tab.multiplayer {
                    let controller = multiplayer.current_controller.as_deref().unwrap_or("None");
                    let owner = &multiplayer.owner_id;
                    let participants_count = multiplayer.participants.len();

                    let mut mp_strip = div()
                        .id("multiplayer-control-strip")
                        .flex()
                        .flex_wrap()
                        .items_center()
                        .justify_between()
                        .gap_3()
                        .px_3()
                        .py_2()
                        .rounded_md()
                        .bg(rgb(MacTheme::SURFACE))
                        .border_1()
                        .border_color(rgb(MacTheme::SEPARATOR));

                    let mut info_left = div().flex().items_center().gap_3();
                    info_left = info_left.child(
                        div()
                            .flex()
                            .items_center()
                            .gap_1p5()
                            .text_sm()
                            .font_weight(FontWeight::BOLD)
                            .text_color(rgb(MacTheme::ACCENT_BLUE))
                            .child(
                                crate::ui::icon::Icon::new(crate::ui::icon::IconName::TeamMembers)
                                    .size(16.0),
                            )
                            .child(format!("Session: {}", multiplayer.session_id)),
                    );
                    info_left = info_left.child(
                        div()
                            .px_2()
                            .py_0p5()
                            .rounded_sm()
                            .bg(rgb(MacTheme::INPUT_BG))
                            .text_xs()
                            .text_color(rgb(MacTheme::TEXT_PRIMARY))
                            .child(format!("Host: @{owner}")),
                    );
                    info_left = info_left.child(
                        div()
                            .flex()
                            .items_center()
                            .gap_1()
                            .px_2()
                            .py_0p5()
                            .rounded_sm()
                            .bg(if controller == "local_user" {
                                rgb(MacTheme::SUCCESS)
                            } else {
                                rgb(MacTheme::WARNING)
                            })
                            .text_xs()
                            .font_weight(FontWeight::BOLD)
                            .text_color(if controller == "local_user" {
                                rgb(0xffffff)
                            } else {
                                rgb(0x000000)
                            })
                            .child(
                                crate::ui::icon::Icon::new(crate::ui::icon::IconName::Edit)
                                    .size(12.0),
                            )
                            .child(format!("Active Writer: @{controller}")),
                    );
                    info_left = info_left.child(
                        div()
                            .text_xs()
                            .text_color(rgb(MacTheme::TEXT_SECONDARY))
                            .child(format!("{participants_count} participant(s)")),
                    );

                    if multiplayer.server_session_id.is_some() {
                        info_left = info_left.child(
                            div()
                                .px_2()
                                .py_0p5()
                                .rounded_sm()
                                .bg(rgb(MacTheme::ACCENT_BLUE))
                                .text_xs()
                                .font_weight(FontWeight::BOLD)
                                .text_color(rgb(0xffffff))
                                .child(format!(
                                    "🔒 E2EE Relay · Lease #{}",
                                    multiplayer.lease_token
                                )),
                        );
                    }

                    mp_strip = mp_strip.child(info_left);

                    let mut mp_actions = div().flex().items_center().gap_2();

                    if participants_count > 1 {
                        let next_target = multiplayer
                            .participants
                            .iter()
                            .find(|p| Some(&p.user_id) != multiplayer.current_controller.as_ref())
                            .map(|p| p.user_id.clone())
                            .unwrap_or_else(|| owner.clone());
                        let target_label = next_target.clone();

                        mp_actions = mp_actions.child(
                            div()
                                .id("transfer-writer-btn")
                                .px_2()
                                .py_1()
                                .rounded_sm()
                                .bg(rgb(MacTheme::ACCENT_BLUE))
                                .text_xs()
                                .text_color(rgb(0xffffff))
                                .cursor_pointer()
                                .on_click(cx.listener(move |app, _, _, cx| {
                                    app.grant_multiplayer_control(&next_target, cx);
                                }))
                                .child(format!("Grant Control to @{target_label}")),
                        );
                    }

                    if multiplayer.current_controller.as_deref() != Some(owner) {
                        mp_actions = mp_actions.child(
                            div()
                                .id("revoke-writer-btn")
                                .px_2()
                                .py_1()
                                .rounded_sm()
                                .bg(rgb(MacTheme::WARNING))
                                .text_xs()
                                .text_color(rgb(0x000000))
                                .cursor_pointer()
                                .on_click(cx.listener(|app, _, _, cx| {
                                    app.revoke_multiplayer_control(cx);
                                }))
                                .child(
                                    div()
                                        .flex()
                                        .items_center()
                                        .gap_1()
                                        .child(
                                            crate::ui::icon::Icon::new(
                                                crate::ui::icon::IconName::MemberRevoke,
                                            )
                                            .size(12.0),
                                        )
                                        .child("Revoke to Host"),
                                ),
                        );
                    }

                    mp_actions = mp_actions.child(
                        div()
                            .id("add-demo-collaborator-btn")
                            .px_2()
                            .py_1()
                            .rounded_sm()
                            .bg(rgb(MacTheme::INPUT_BG))
                            .text_xs()
                            .text_color(rgb(MacTheme::TEXT_PRIMARY))
                            .cursor_pointer()
                            .on_click(cx.listener(|app, _, _, cx| {
                                app.add_multiplayer_demo_participant(cx);
                            }))
                            .child(
                                div()
                                    .flex()
                                    .items_center()
                                    .gap_1()
                                    .child(
                                        crate::ui::icon::Icon::new(
                                            crate::ui::icon::IconName::InviteMember,
                                        )
                                        .size(12.0),
                                    )
                                    .child("Add Teammate"),
                            ),
                    );

                    mp_actions = mp_actions.child(
                        div()
                            .id("end-multiplayer-session-btn")
                            .px_2()
                            .py_1()
                            .rounded_sm()
                            .bg(rgb(MacTheme::DANGER))
                            .text_xs()
                            .text_color(rgb(0xffffff))
                            .cursor_pointer()
                            .on_click(cx.listener(|app, _, _, cx| {
                                app.toggle_multiplayer_on_active_tab(cx);
                            }))
                            .child(
                                div()
                                    .flex()
                                    .items_center()
                                    .gap_1()
                                    .child(
                                        crate::ui::icon::Icon::new(
                                            crate::ui::icon::IconName::Disconnect,
                                        )
                                        .size(12.0),
                                    )
                                    .child("End"),
                            ),
                    );

                    mp_strip = mp_strip.child(mp_actions);
                    body = body.child(mp_strip);
                }

                if !is_sftp_dual_pane && self.snippets_panel_open {
                    let mut snippets_bar = div()
                        .id("snippets-drawer")
                        .flex()
                        .flex_wrap()
                        .items_center()
                        .gap_2()
                        .p_3()
                        .bg(rgb(MacTheme::SURFACE))
                        .rounded_md()
                        .border_1()
                        .border_color(rgb(MacTheme::SEPARATOR));

                    if self.snippets.is_empty() {
                        snippets_bar = snippets_bar.child(
                            div()
                                .text_xs()
                                .text_color(rgb(MacTheme::TEXT_TERTIARY))
                                .child(
                                "No saved snippets found. Add snippets via `shellumi snippet add`.",
                            ),
                        );
                    } else {
                        for snippet in &self.snippets {
                            let snip_id = snippet.id;
                            let snip_name = snippet.name.clone();
                            let snip_cmd = snippet.command.clone();
                            let item = div()
                                .id(("snippet-item", snip_id as usize))
                                .flex()
                                .items_center()
                                .gap_2()
                                .px_2()
                                .py_1()
                                .bg(rgb(MacTheme::INPUT_BG))
                                .rounded_sm()
                                .border_1()
                                .border_color(rgb(MacTheme::SEPARATOR))
                                .child(
                                    div()
                                        .text_xs()
                                        .font_weight(FontWeight::BOLD)
                                        .text_color(rgb(MacTheme::TEXT_PRIMARY))
                                        .child(snip_name),
                                )
                                .child(
                                    div()
                                        .text_xs()
                                        .text_color(rgb(MacTheme::TEXT_SECONDARY))
                                        .font_family(MONOSPACE_FONT)
                                        .child(if snip_cmd.len() > 30 {
                                            format!("{}…", &snip_cmd[..30])
                                        } else {
                                            snip_cmd
                                        }),
                                )
                                .child(
                                    div()
                                        .id(("snippet-paste", snip_id as usize))
                                        .px_2()
                                        .py_0p5()
                                        .bg(rgb(MacTheme::SURFACE_HOVER))
                                        .text_color(rgb(MacTheme::TEXT_PRIMARY))
                                        .rounded_sm()
                                        .text_xs()
                                        .cursor_pointer()
                                        .on_click(cx.listener(move |app, _, _, cx| {
                                            app.insert_snippet(snip_id, false, cx);
                                            cx.stop_propagation();
                                        }))
                                        .child("Paste"),
                                )
                                .child(
                                    div()
                                        .id(("snippet-run", snip_id as usize))
                                        .px_2()
                                        .py_0p5()
                                        .bg(rgb(MacTheme::SUCCESS))
                                        .text_color(rgb(0xffffff))
                                        .rounded_sm()
                                        .text_xs()
                                        .cursor_pointer()
                                        .on_click(cx.listener(move |app, _, _, cx| {
                                            app.insert_snippet(snip_id, true, cx);
                                            cx.stop_propagation();
                                        }))
                                        .child("Run"),
                                )
                                .child(
                                    div()
                                        .id(("snippet-batch", snip_id as usize))
                                        .px_2()
                                        .py_0p5()
                                        .bg(rgb(MacTheme::ACCENT_BLUE))
                                        .text_color(rgb(0xffffff))
                                        .rounded_sm()
                                        .text_xs()
                                        .cursor_pointer()
                                        .on_click(cx.listener(move |app, _, _, cx| {
                                            app.open_batch_modal(snip_id, cx);
                                            cx.stop_propagation();
                                        }))
                                        .child("⚡ Multi-Host"),
                                );
                            snippets_bar = snippets_bar.child(item);
                        }
                    }
                    body = body.child(snippets_bar);
                }

                if let Some(warning) = &self.broadcast_warning {
                    let warning_msg = warning.clone();
                    body = body.child(
                        div()
                            .id("broadcast-warning-banner")
                            .flex()
                            .items_center()
                            .justify_between()
                            .px_4()
                            .py_2()
                            .rounded_md()
                            .bg(rgb(0x4a1818))
                            .border_1()
                            .border_color(rgb(MacTheme::DANGER))
                            .text_color(rgb(MacTheme::DANGER))
                            .text_sm()
                            .child(format!("⚠️ {warning_msg}"))
                            .child(
                                div()
                                    .id("dismiss-broadcast-warning")
                                    .px_2()
                                    .py_0p5()
                                    .rounded_sm()
                                    .bg(rgb(MacTheme::DANGER))
                                    .text_color(rgb(0xffffff))
                                    .cursor_pointer()
                                    .on_click(cx.listener(|app, _, _, cx| {
                                        app.broadcast_warning = None;
                                        cx.notify();
                                    }))
                                    .child("Dismiss"),
                            ),
                    );
                }

                if let Some(resources) = self.render_terminal_resources() {
                    body = body.child(resources);
                }

                let use_layout_tree =
                    tab.split != Some(SplitDirection::Grid) && tab.layout_tree.is_some();
                let mut panes_container = if use_layout_tree {
                    div().min_h_0().min_w_0().flex().flex_1()
                } else {
                    match tab.split {
                        Some(SplitDirection::Grid) => div()
                            .grid()
                            .grid_cols(2)
                            .grid_rows(2)
                            .gap_3()
                            .flex_1()
                            .min_h_0()
                            .min_w_0(),
                        Some(SplitDirection::Vertical) => {
                            div().min_h_0().min_w_0().flex().flex_row().gap_3().flex_1()
                        }
                        Some(SplitDirection::Horizontal) => {
                            div().min_h_0().min_w_0().flex().flex_col().gap_3().flex_1()
                        }
                        None => div().min_h_0().min_w_0().flex().flex_col().flex_1(),
                    }
                };
                let mut rendered_panes: std::collections::HashMap<u64, gpui::AnyElement> =
                    std::collections::HashMap::new();

                for (pane_idx, pane) in tab.panes.iter().enumerate() {
                    let pane_id = pane.id;
                    let is_active_pane = tab.active_pane_idx == pane_idx;
                    let grid = pane.terminal.grid();

                    let mut pane_el = div()
                        .id(("terminal-pane", pane_id))
                        .min_h_0()
                        .min_w_0()
                        .overflow_hidden()
                        .flex_1()
                        .flex()
                        .flex_col()
                        .gap_2()
                        .p_2()
                        .rounded_md()
                        .bg(rgb(MacTheme::SURFACE))
                        .border_1()
                        .border_color(if is_active_pane {
                            rgb(MacTheme::ACCENT_BLUE)
                        } else {
                            rgb(MacTheme::BORDER)
                        })
                        .on_click(cx.listener(move |app, _, _, cx| {
                            if let Some(active_idx) = app.active_tab_idx {
                                if let Some(tab) = app.tabs.get_mut(active_idx) {
                                    tab.active_pane_idx = pane_idx;
                                    cx.notify();
                                }
                            }
                        }));

                    // Pane controls header
                    let mut pane_controls = div()
                        .flex()
                        .items_center()
                        .justify_between()
                        .px_2()
                        .py_1()
                        .bg(rgb(MacTheme::SURFACE))
                        .rounded_sm();

                    let mut pane_info_group = div().flex().items_center().gap_2();

                    let pane_info = format!(
                        "{} · {}x{} · Cursor: row {}, col {}",
                        pane.name,
                        grid.cols(),
                        grid.rows(),
                        grid.cursor().row + 1,
                        grid.cursor().col + 1
                    );
                    pane_info_group = pane_info_group.child(
                        div()
                            .text_xs()
                            .text_color(if is_active_pane {
                                rgb(MacTheme::ACCENT_BLUE)
                            } else {
                                rgb(MacTheme::TEXT_SECONDARY)
                            })
                            .child(pane_info),
                    );

                    // Semantic CWD badge
                    if let Some(cwd) = pane.terminal.current_working_directory() {
                        let display_cwd = if cwd.len() > 25 {
                            format!("…{}", &cwd[cwd.len() - 24..])
                        } else {
                            cwd.to_string()
                        };
                        pane_info_group = pane_info_group.child(
                            div()
                                .flex()
                                .items_center()
                                .gap_1()
                                .px_1p5()
                                .py_0p5()
                                .rounded_sm()
                                .bg(rgb(MacTheme::INPUT_BG))
                                .text_color(rgb(MacTheme::TEXT_PRIMARY))
                                .text_xs()
                                .child(
                                    crate::ui::icon::Icon::new(
                                        crate::ui::icon::IconName::LocalFiles,
                                    )
                                    .size(12.0),
                                )
                                .child(display_cwd),
                        );
                    }

                    // Exit code badge
                    if let Some(code) = pane.terminal.last_exit_code() {
                        let (bg_color, fg_color, text) = if code == 0 {
                            (rgb(0x133820), rgb(MacTheme::SUCCESS), "✓ 0".to_string())
                        } else {
                            (rgb(0x4a1818), rgb(MacTheme::DANGER), format!("✗ {}", code))
                        };
                        pane_info_group = pane_info_group.child(
                            div()
                                .px_1p5()
                                .py_0p5()
                                .rounded_sm()
                                .bg(bg_color)
                                .text_color(fg_color)
                                .text_xs()
                                .child(text),
                        );
                    }

                    // Passive password prompt detection
                    let cursor_row = grid.cursor().row;
                    if let Some(current_line) = pane.terminal.row_text(cursor_row) {
                        if let Some(prompt_match) = PasswordPromptDetector::detect(&current_line) {
                            pane_info_group = pane_info_group.child(
                                div()
                                    .flex()
                                    .items_center()
                                    .gap_1()
                                    .px_1p5()
                                    .py_0p5()
                                    .rounded_sm()
                                    .bg(rgb(0x3a2817))
                                    .text_color(rgb(MacTheme::WARNING))
                                    .text_xs()
                                    .child(
                                        crate::ui::icon::Icon::new(
                                            crate::ui::icon::IconName::Password,
                                        )
                                        .size(12.0),
                                    )
                                    .child(format!("Prompt: {:?}", prompt_match.kind)),
                            );
                        }
                    }

                    pane_controls = pane_controls.child(pane_info_group);

                    let mut pane_btn_group = div().flex().items_center().gap_1();
                    let is_recording = pane.terminal.is_recording();
                    let is_rec_paused = pane.terminal.is_recording_paused();
                    let is_rec_input = pane.terminal.is_recording_input_enabled();
                    let record_btn_label = if is_recording {
                        let dur = pane.terminal.recording_duration();
                        format!("⏹ Stop ({})", format_duration_hms(dur.as_secs_f64()))
                    } else {
                        "⏺ Record".to_string()
                    };

                    pane_btn_group = pane_btn_group.child(
                        AppButton::control(
                            ("toggle-pane-recording", pane_id),
                            if is_recording {
                                ButtonVariant::Danger
                            } else {
                                ButtonVariant::Secondary
                            },
                            ButtonSize::Sm,
                            false,
                        )
                        .on_click(cx.listener(move |app, _, _, cx| {
                            app.toggle_pane_recording(pane_id, cx);
                            cx.stop_propagation();
                        }))
                        .child(record_btn_label),
                    );
                    if is_recording {
                        pane_btn_group = pane_btn_group
                            .child(
                                AppButton::control(
                                    ("pause-pane-recording", pane_id),
                                    ButtonVariant::Secondary,
                                    ButtonSize::Sm,
                                    is_rec_paused,
                                )
                                .on_click(cx.listener(move |app, _, _, cx| {
                                    app.toggle_pause_pane_recording(pane_id, cx);
                                    cx.stop_propagation();
                                }))
                                .child(if is_rec_paused {
                                    "▶ Resume"
                                } else {
                                    "⏸ Pause"
                                }),
                            )
                            .child(
                                AppButton::control(
                                    ("toggle-rec-input", pane_id),
                                    ButtonVariant::Secondary,
                                    ButtonSize::Sm,
                                    is_rec_input,
                                )
                                .on_click(cx.listener(move |app, _, _, cx| {
                                    app.toggle_pane_recording_input(pane_id, cx);
                                    cx.stop_propagation();
                                }))
                                .child(if is_rec_input {
                                    "Keys: ON"
                                } else {
                                    "Keys: OFF"
                                }),
                            );
                    }

                    pane_btn_group = pane_btn_group.child(
                        AppButton::control(
                            ("toggle-search", pane_id),
                            ButtonVariant::Secondary,
                            ButtonSize::Sm,
                            pane.search_open,
                        )
                        .on_click(cx.listener(move |app, _, _, cx| {
                            app.toggle_search(pane_id, cx);
                            cx.stop_propagation();
                        }))
                        .child("Search"),
                    );

                    if tab.panes.len() > 1 && self.broadcast_manager.is_enabled() {
                        let is_excluded = self.broadcast_manager.is_pane_excluded(pane_id);
                        pane_btn_group = pane_btn_group.child(
                            AppButton::control(
                                ("toggle-pane-broadcast", pane_id),
                                ButtonVariant::Secondary,
                                ButtonSize::Sm,
                                !is_excluded,
                            )
                            .on_click(cx.listener(move |app, _, _, cx| {
                                app.broadcast_manager.toggle_pane_exclusion(pane_id);
                                cx.notify();
                                cx.stop_propagation();
                            }))
                            .child(if is_excluded {
                                "🔇 Excluded"
                            } else {
                                "📡 Broadcast"
                            }),
                        );
                    }

                    if tab.panes.len() > 1 {
                        pane_btn_group = pane_btn_group.child(
                            AppButton::control(
                                ("close-pane", pane_id),
                                ButtonVariant::Danger,
                                ButtonSize::Sm,
                                false,
                            )
                            .on_click(cx.listener(move |app, _, window, cx| {
                                app.close_pane(pane_id, window, cx);
                                cx.stop_propagation();
                            }))
                            .child("✕ Close"),
                        );
                    }
                    pane_controls = pane_controls.child(pane_btn_group);
                    pane_el = pane_el.child(pane_controls);

                    // Search toolbar (if open)
                    if pane.search_open {
                        let match_count = pane.search_matches.len();
                        let match_label = match (match_count, pane.current_match_idx) {
                            (0, _) => "No matches".to_string(),
                            (c, Some(i)) => format!("{}/{} matches", i + 1, c),
                            (c, None) => format!("{c} matches"),
                        };
                        let search_bar = div()
                            .flex()
                            .items_center()
                            .gap_2()
                            .p_2()
                            .bg(rgb(MacTheme::SURFACE))
                            .rounded_sm()
                            .border_1()
                            .border_color(rgb(MacTheme::SEPARATOR))
                            .child(div().flex_1().child(pane.search_input.clone()))
                            .child(
                                AppButton::control(
                                    ("exec-search", pane_id),
                                    ButtonVariant::Primary,
                                    ButtonSize::Sm,
                                    false,
                                )
                                .on_click(cx.listener(move |app, _, _, cx| {
                                    app.execute_search(pane_id, cx);
                                    cx.stop_propagation();
                                }))
                                .child("Find"),
                            )
                            .child(
                                AppButton::control(
                                    ("prev-search", pane_id),
                                    ButtonVariant::Secondary,
                                    ButtonSize::Sm,
                                    false,
                                )
                                .on_click(cx.listener(move |app, _, _, cx| {
                                    app.search_prev(pane_id, cx);
                                    cx.stop_propagation();
                                }))
                                .child("↑"),
                            )
                            .child(
                                AppButton::control(
                                    ("next-search", pane_id),
                                    ButtonVariant::Secondary,
                                    ButtonSize::Sm,
                                    false,
                                )
                                .on_click(cx.listener(move |app, _, _, cx| {
                                    app.search_next(pane_id, cx);
                                    cx.stop_propagation();
                                }))
                                .child("↓"),
                            )
                            .child(
                                AppButton::control(
                                    ("case-search", pane_id),
                                    ButtonVariant::Secondary,
                                    ButtonSize::Sm,
                                    pane.search_case_sensitive,
                                )
                                .on_click(cx.listener(move |app, _, _, cx| {
                                    app.toggle_search_case_sensitive(pane_id, cx);
                                    cx.stop_propagation();
                                }))
                                .child("Aa"),
                            )
                            .child(
                                AppButton::control(
                                    ("regex-search", pane_id),
                                    ButtonVariant::Secondary,
                                    ButtonSize::Sm,
                                    pane.search_regex,
                                )
                                .on_click(cx.listener(move |app, _, _, cx| {
                                    app.toggle_search_regex(pane_id, cx);
                                    cx.stop_propagation();
                                }))
                                .child(".*"),
                            )
                            .child(
                                div()
                                    .text_xs()
                                    .text_color(if pane.search_error.is_some() {
                                        rgb(MacTheme::DANGER)
                                    } else {
                                        rgb(MacTheme::TEXT_TERTIARY)
                                    })
                                    .child(pane.search_error.clone().unwrap_or(match_label)),
                            );
                        pane_el = pane_el.child(search_bar);
                    }

                    if let Some(message) = &pane.message {
                        pane_el = pane_el.child(
                            div()
                                .px_2()
                                .py_1()
                                .text_sm()
                                .text_color(rgb(MacTheme::DANGER))
                                .child(message.clone()),
                        );
                    }

                    // Terminal screen rendering with viewport virtualization & search highlights
                    let font_size = self.desktop.preferences.terminal_font_size as f32;
                    let line_height = self.desktop.preferences.terminal_line_height();
                    let palette =
                        terminal_theme::Palette::from(self.desktop.preferences.terminal_theme);
                    let terminal_font =
                        crate::terminal_fonts::effective(self.desktop.preferences.terminal_font);
                    let is_bell_flashing = pane
                        .bell_flash_until
                        .is_some_and(|until| until > std::time::Instant::now());
                    let old_viewport_geometry = pane.viewport_geometry;
                    let pane_cell_w = old_viewport_geometry
                        .map(|g| g.cell_width)
                        .unwrap_or(font_size * 0.6);
                    let pane_selection = pane.selection;
                    let pane_cols = grid.cols();
                    let mut screen = div()
                        .id(("terminal-screen", pane_id))
                        .track_focus(&pane.focus_handle)
                        .key_context("TerminalPane")
                        .line_height(px(line_height))
                        .track_scroll(&pane.scroll)
                        .text_size(px(self.desktop.preferences.terminal_font_size as f32))
                        .min_h_0()
                        .min_w_0()
                        .flex_1()
                        .overflow_y_scroll()
                        .font_family(terminal_font)
                        .bg(if is_bell_flashing {
                            rgb(0x282038)
                        } else {
                            gpui::rgb(palette.background)
                        })
                        .text_color(gpui::rgb(palette.foreground))
                        .p_3()
                        .flex()
                        .flex_col()
                        .on_mouse_down(
                            gpui::MouseButton::Left,
                            cx.listener(move |app, event: &gpui::MouseDownEvent, window, cx| {
                                handle_terminal_mouse_down(
                                    app,
                                    pane_id,
                                    0,
                                    event.position,
                                    &event.modifiers,
                                    window,
                                    cx,
                                );
                            }),
                        )
                        .on_mouse_down(
                            gpui::MouseButton::Middle,
                            cx.listener(move |app, event: &gpui::MouseDownEvent, window, cx| {
                                handle_terminal_mouse_down(
                                    app,
                                    pane_id,
                                    1,
                                    event.position,
                                    &event.modifiers,
                                    window,
                                    cx,
                                );
                            }),
                        )
                        .on_mouse_down(
                            gpui::MouseButton::Right,
                            cx.listener(move |app, event: &gpui::MouseDownEvent, window, cx| {
                                handle_terminal_mouse_down(
                                    app,
                                    pane_id,
                                    2,
                                    event.position,
                                    &event.modifiers,
                                    window,
                                    cx,
                                );
                            }),
                        )
                        .on_mouse_up(
                            gpui::MouseButton::Left,
                            cx.listener(move |app, event: &gpui::MouseUpEvent, _window, cx| {
                                handle_terminal_mouse_up(
                                    app,
                                    pane_id,
                                    0,
                                    event.position,
                                    &event.modifiers,
                                    cx,
                                );
                            }),
                        )
                        .on_mouse_up(
                            gpui::MouseButton::Middle,
                            cx.listener(move |app, event: &gpui::MouseUpEvent, _window, cx| {
                                handle_terminal_mouse_up(
                                    app,
                                    pane_id,
                                    1,
                                    event.position,
                                    &event.modifiers,
                                    cx,
                                );
                            }),
                        )
                        .on_mouse_up(
                            gpui::MouseButton::Right,
                            cx.listener(move |app, event: &gpui::MouseUpEvent, _window, cx| {
                                handle_terminal_mouse_up(
                                    app,
                                    pane_id,
                                    2,
                                    event.position,
                                    &event.modifiers,
                                    cx,
                                );
                            }),
                        )
                        .on_mouse_move(cx.listener(
                            move |app, event: &gpui::MouseMoveEvent, _window, cx| {
                                if let Some(tab) =
                                    app.active_tab_idx.and_then(|i| app.tabs.get_mut(i))
                                {
                                    if let Some(p) = tab.panes.iter_mut().find(|p| p.id == pane_id)
                                    {
                                        if p.is_selecting {
                                            if let Some(geom) = p.viewport_geometry {
                                                let scroll_y =
                                                    f32::from(p.scroll.offset().y).min(0.0).abs();
                                                let total_rows = p.terminal.scrollback_count()
                                                    + p.terminal.grid().rows();
                                                let (abs_row, col) = geom.hit_test_logical(
                                                    f32::from(event.position.x),
                                                    f32::from(event.position.y),
                                                    scroll_y,
                                                    total_rows,
                                                );
                                                if let Some(sel) = &mut p.selection {
                                                    sel.end_line = abs_row;
                                                    sel.end_col = col;
                                                    cx.notify();
                                                }
                                            }
                                        } else if p.terminal.modes().mouse_mode
                                            != shellumi_terminal::MouseTrackingMode::None
                                        {
                                            let btn = p.pressed_mouse_button.unwrap_or(3);
                                            send_mouse_to_pane(
                                                p,
                                                btn,
                                                event.position,
                                                p.pressed_mouse_button.is_some(),
                                                true,
                                                &event.modifiers,
                                            );
                                        }
                                    }
                                }
                            },
                        ))
                        .on_scroll_wheel(cx.listener(
                            move |app, event: &gpui::ScrollWheelEvent, _window, cx| {
                                if let Some(tab) =
                                    app.active_tab_idx.and_then(|i| app.tabs.get_mut(i))
                                {
                                    if let Some(p) = tab.panes.iter_mut().find(|p| p.id == pane_id)
                                    {
                                        if p.terminal.modes().mouse_mode
                                            != shellumi_terminal::MouseTrackingMode::None
                                            && !event.modifiers.shift
                                        {
                                            let dy = f32::from(
                                                event.delta.pixel_delta(px(line_height)).y,
                                            );
                                            if dy.abs() > f32::EPSILON {
                                                let btn = if dy > 0.0 { 64 } else { 65 };
                                                if send_mouse_to_pane(
                                                    p,
                                                    btn,
                                                    event.position,
                                                    true,
                                                    false,
                                                    &event.modifiers,
                                                ) {
                                                    cx.stop_propagation();
                                                }
                                            }
                                        }
                                    }
                                }
                            },
                        ));

                    let scrollback_len = pane.terminal.scrollback_count();
                    let screen_rows = grid.rows();
                    let total_rows = scrollback_len + screen_rows;
                    let scroll_offset_y = f32::from(pane.scroll.offset().y).min(0.0).abs();
                    let viewport_h = f32::from(pane.scroll.bounds().size.height)
                        .max(line_height * screen_rows as f32);
                    let overscan = 4usize;
                    let first_visible = ((scroll_offset_y / line_height).floor() as usize)
                        .saturating_sub(overscan)
                        .min(total_rows);
                    let visible_count = (viewport_h / line_height).ceil() as usize + overscan * 2;
                    let last_visible = (first_visible + visible_count).min(total_rows);

                    if first_visible > 0 {
                        screen = screen.child(
                            div()
                                .h(px(first_visible as f32 * line_height))
                                .flex_shrink_0(),
                        );
                    }

                    for abs_row in first_visible..last_visible {
                        let sel_range = pane_selection
                            .and_then(|sel| selection_range_for_abs_row(sel, abs_row, pane_cols));
                        if abs_row < scrollback_len {
                            let i = abs_row;
                            let mut highlight_ranges = Vec::new();
                            if !pane.search_query.is_empty() {
                                for m in &pane.search_matches {
                                    if m.buffer == SearchBuffer::Scrollback(i) {
                                        highlight_ranges.push(m.col_start..m.col_end);
                                    }
                                }
                            }
                            if let Some(range) = sel_range {
                                highlight_ranges.push(range);
                            }
                            if let Some(spans) = if highlight_ranges.is_empty() {
                                pane.terminal.scrollback_row_spans(i)
                            } else {
                                pane.terminal
                                    .scrollback_row_spans_highlighted(i, &highlight_ranges)
                            } {
                                screen = screen.child(render_themed_terminal_spans(
                                    spans,
                                    line_height,
                                    palette,
                                ));
                            }
                        } else {
                            let r = abs_row - scrollback_len;
                            let mut highlight_ranges = Vec::new();
                            if !pane.search_query.is_empty() {
                                for m in &pane.search_matches {
                                    if m.buffer == SearchBuffer::Screen(r) {
                                        highlight_ranges.push(m.col_start..m.col_end);
                                    }
                                }
                            }
                            if let Some(range) = sel_range {
                                highlight_ranges.push(range);
                            }
                            if let Some(spans) = if highlight_ranges.is_empty() {
                                pane.terminal.row_spans(r)
                            } else {
                                pane.terminal.row_spans_highlighted(r, &highlight_ranges)
                            } {
                                let mut row_el =
                                    render_themed_terminal_spans(spans, line_height, palette);
                                if grid.cursor().visible && grid.cursor().row == r {
                                    let cursor_left = grid.cursor().col as f32 * pane_cell_w;
                                    let cursor_indicator = match pane.terminal.modes().cursor_shape
                                    {
                                        shellumi_terminal::CursorShape::Block => div()
                                            .absolute()
                                            .top_0()
                                            .left(px(cursor_left))
                                            .w(px(pane_cell_w))
                                            .h(px(line_height))
                                            .bg(rgba((palette.cursor << 8) | 0x66)),
                                        shellumi_terminal::CursorShape::Underline => div()
                                            .absolute()
                                            .top(px(line_height - 2.0))
                                            .left(px(cursor_left))
                                            .w(px(pane_cell_w))
                                            .h(px(2.0))
                                            .bg(gpui::rgb(palette.cursor)),
                                        shellumi_terminal::CursorShape::Beam => div()
                                            .absolute()
                                            .top_0()
                                            .left(px(cursor_left))
                                            .w(px(2.0))
                                            .h(px(line_height))
                                            .bg(gpui::rgb(palette.cursor)),
                                    };
                                    row_el = row_el.relative().child(cursor_indicator);
                                }
                                screen = screen.child(row_el);
                            }
                        }
                    }

                    if last_visible < total_rows {
                        screen = screen.child(
                            div()
                                .h(px((total_rows - last_visible) as f32 * line_height))
                                .flex_shrink_0(),
                        );
                    }

                    let view = cx.entity().downgrade();
                    let old_dimensions = (grid.rows(), grid.cols());
                    let resize_sensor = gpui::canvas(
                        move |bounds, window, cx| {
                            let font = gpui::font(terminal_font);
                            let font_id = window.text_system().resolve_font(&font);
                            let width = window
                                .text_system()
                                .advance(font_id, px(font_size), 'M')
                                .map(|s| f32::from(s.width))
                                .unwrap_or(font_size * 0.6);
                            let dimensions = desktop::terminal_dimensions(
                                f32::from(bounds.size.width) - 24.0,
                                f32::from(bounds.size.height) - 24.0,
                                width,
                                line_height,
                            );
                            let new_geometry = TerminalViewportGeometry {
                                origin_x: f32::from(bounds.origin.x),
                                origin_y: f32::from(bounds.origin.y),
                                width: f32::from(bounds.size.width),
                                height: f32::from(bounds.size.height),
                                padding: 12.0,
                                cell_width: width.max(4.0),
                                line_height: line_height.max(1.0),
                                rows: dimensions.0,
                                cols: dimensions.1,
                            };
                            if dimensions != old_dimensions
                                || old_viewport_geometry != Some(new_geometry)
                            {
                                cx.defer(move |cx| {
                                    let _ = view.update(cx, |app, cx| {
                                        if let Some(pane) = app
                                            .tabs
                                            .iter_mut()
                                            .flat_map(|tab| &mut tab.panes)
                                            .find(|pane| pane.id == pane_id)
                                        {
                                            let mut changed = false;
                                            if pane.viewport_geometry != Some(new_geometry) {
                                                pane.viewport_geometry = Some(new_geometry);
                                                changed = true;
                                            }
                                            if (
                                                pane.terminal.grid().rows(),
                                                pane.terminal.grid().cols(),
                                            ) != dimensions
                                            {
                                                pane.terminal.resize(dimensions.0, dimensions.1);
                                                if let Some(session) = &pane.session {
                                                    let _ = session.resize(
                                                        dimensions.0 as u16,
                                                        dimensions.1 as u16,
                                                    );
                                                }
                                                changed = true;
                                            }
                                            if changed {
                                                cx.notify();
                                            }
                                        }
                                    });
                                });
                            }
                        },
                        |_, _, _, _| {},
                    )
                    .absolute()
                    .inset_0();
                    let scroll_handle = pane.scroll.clone();
                    let scrollbar = gpui::canvas(
                        |_, _, _| (),
                        move |bounds, _, window, _| {
                            let maximum = f32::from(scroll_handle.max_offset().height);
                            if maximum > 0.0 {
                                let height = f32::from(bounds.size.height);
                                let thumb_height =
                                    (height * height / (height + maximum)).max(24.0).min(height);
                                let fraction = (-f32::from(scroll_handle.offset().y) / maximum)
                                    .clamp(0.0, 1.0);
                                let origin = gpui::point(
                                    bounds.origin.x,
                                    bounds.origin.y + px((height - thumb_height) * fraction),
                                );
                                window.paint_quad(gpui::fill(
                                    gpui::Bounds::new(origin, size(px(4.0), px(thumb_height))),
                                    rgb(MacTheme::SURFACE_HOVER),
                                ));
                            }
                        },
                    )
                    .absolute()
                    .right_0()
                    .top_0()
                    .bottom_0()
                    .w(px(5.0));
                    pane_el = pane_el.child(
                        div()
                            .relative()
                            .flex_1()
                            .min_h_0()
                            .min_w_0()
                            .overflow_hidden()
                            .flex()
                            .child(screen)
                            .child(resize_sensor)
                            .child(scrollbar),
                    );
                    rendered_panes.insert(pane_id, pane_el.into_any_element());
                }
                if use_layout_tree {
                    if let Some(ref tree) = tab.layout_tree {
                        panes_container =
                            panes_container.child(assemble_split_node(tree, &mut rendered_panes));
                    }
                } else {
                    for pane in &tab.panes {
                        if let Some(el) = rendered_panes.remove(&pane.id) {
                            panes_container = panes_container.child(el);
                        }
                    }
                }

                let result = if is_sftp_dual_pane {
                    let sftp_state = tab.sftp_state.as_ref().unwrap();
                    let row = div().flex().flex_1().min_h_0();
                    root.child(
                        row.child(
                            self.workspace_with_notice(
                                body.child(self.render_sftp_dual_pane(active_idx, sftp_state, cx))
                                    .into_any_element(),
                                cx,
                            ),
                        ),
                    )
                } else if let Some(rd_state) = &tab.remote_desktop_state {
                    let mut row = div().flex().flex_1().min_h_0().min_w_0();
                    if self.sidebar_visible {
                        row = row.child(self.workspace_sidebar("Remote Desktop", cx));
                    }
                    let session_view =
                        self.render_remote_desktop_session(active_idx, rd_state, window, cx);
                    let telemetry_for_session =
                        self.inspector_coordinator
                            .active()
                            .is_some_and(|inspector| {
                                inspector.target
                                    == ui::inspector::InspectorTarget::Session(Some(tab.id))
                            });
                    let session_body = body.child(session_view);
                    if telemetry_for_session {
                        let workspace = self.compose_workspace_with_inspector(
                            session_body.into_any_element(),
                            window,
                            cx,
                        );
                        root.child(row.child(workspace))
                    } else {
                        root.child(
                            row.child(
                                self.workspace_with_notice(session_body.into_any_element(), cx),
                            ),
                        )
                    }
                } else {
                    let mut row = div().flex().flex_1().min_h_0();
                    if self.sidebar_visible {
                        row = row.child(self.workspace_sidebar("Terminal", cx));
                    }
                    let terminal_body = body.child(panes_container);
                    if self.inspector_coordinator.is_open() {
                        let workspace = self.compose_workspace_with_inspector(
                            terminal_body.into_any_element(),
                            window,
                            cx,
                        );
                        root.child(row.child(workspace))
                    } else {
                        root.child(row.child(
                            self.workspace_with_notice(terminal_body.into_any_element(), cx),
                        ))
                    }
                };
                return self.session_overlays(result, window, cx);
            }
        }
        self.render_hosts_view(root, window, cx)
    }
}

fn inventory_route_has_motion(page: &str, playback: bool) -> bool {
    !playback
        && matches!(
            page,
            "Overview"
                | "Hosts"
                | "Workspaces"
                | "Keychain"
                | "Known Hosts"
                | "Port Forwarding"
                | "Snippets"
                | "Session Logs"
                | "Integrations"
                | "Settings"
        )
}

impl Shellumi {
    fn session_overlays(
        &mut self,
        mut result: gpui::Stateful<gpui::Div>,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) -> gpui::Stateful<gpui::Div> {
        if let Some(picker) = self.render_terminal_split_picker(cx) {
            result = result.child(picker);
        }
        if let Some(guard) = self.render_unsaved_changes_guard(cx) {
            result = result.child(guard);
        }
        if let Some(modal) = &self.conflict_modal {
            result = result.child(self.render_conflict_modal(modal, cx));
        }
        if let Some(modal) = &self.snippet_modal {
            result = result.child(self.render_snippet_modal(modal, cx));
        }
        if let Some(modal) = &self.batch_modal {
            result = result.child(self.render_batch_modal(modal, cx));
        }
        if let Some(palette) = &self.command_palette {
            result = result.child(self.render_command_palette(palette, cx));
        }
        if let Some(modal) = &self.team_modal {
            result = result.child(self.render_team_modal(modal, cx));
        }
        if !self.inspector_coordinator.is_open() {
            if let Some(modal) = &self.tunnel_modal {
                result = result.child(self.render_tunnel_modal(modal, cx));
            }
        }
        if let Some(modal) = &self.diagnostics_modal {
            result = result.child(self.render_diagnostics_modal(modal, cx));
        }
        if let Some(modal) = &self.mobile_modal {
            result = result.child(self.render_mobile_modal(modal, cx));
        }
        if let Some(modal) = &self.shell_integration_modal {
            result = result.child(self.render_shell_integration_modal(modal, cx));
        }
        if let Some(modal) = &self.create_vault_modal {
            result = result.child(self.render_create_vault_modal(modal, cx));
        }
        if let Some(modal) = &self.unlock_vault_modal {
            result = result.child(self.render_unlock_vault_modal(modal, cx));
        }
        if let Some(modal) = &self.invite_modal {
            result = result.child(self.render_invite_team_modal(modal, cx));
        }
        if let Some(modal) = &self.setup_wizard_modal {
            result = result.child(self.render_setup_wizard_modal(modal, cx));
        }
        if let Some(dropdown) = self.render_vault_dropdown_overlay(window, cx) {
            result = result.child(dropdown);
        }
        if let Some(overflow) = self.render_tab_overflow_popover(window, cx) {
            result = result.child(overflow);
        }
        result
    }
}

impl Shellumi {
    pub(crate) fn inventory_route_entrance<E>(
        &self,
        content: E,
        page: &'static str,
        playback: bool,
    ) -> gpui::AnyElement
    where
        E: gpui::Styled + gpui::IntoElement + 'static,
    {
        // Route-scoped state: filtering and ordinary rerenders don't restart
        // the animation. Keep the sidebar, chrome and live canvases steady.
        shellumi_ui::motion::enter(
            content,
            (
                gpui::ElementId::from("inventory-route-motion"),
                gpui::SharedString::from(page),
            ),
            self.desktop.preferences.animations_enabled
                && inventory_route_has_motion(page, playback),
            shellumi_ui::motion::Entrance::Inventory,
        )
    }

    pub(crate) fn workspace_with_notice(
        &self,
        primary: gpui::AnyElement,
        cx: &mut Context<Self>,
    ) -> gpui::Div {
        div()
            .flex()
            .flex_col()
            .flex_1()
            .min_w_0()
            .min_h_0()
            .child(
                div()
                    .flex()
                    .flex_1()
                    .min_w_0()
                    .min_h_0()
                    .overflow_hidden()
                    .child(primary),
            )
            .when(
                self.page != Some("Integrations")
                    || self.desktop.message.is_some()
                    || (self.desktop.preferences.animations_enabled
                        && self.desktop.notice_exiting.is_some()),
                |workspace| workspace.child(self.transient_notice_slot(cx)),
            )
    }

    /// Shared workspace + Unified Inspector composition helper.
    /// Measures the inner workspace container via `gpui::canvas`, switches between
    /// `Side` (split) and `FocusedContent` (inspector replaces primary with Back bar),
    /// and guarantees at most one inspector per window.
    pub(crate) fn compose_workspace_with_inspector(
        &mut self,
        primary: gpui::AnyElement,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) -> gpui::Div {
        let is_open = self.inspector_coordinator.is_open();
        let geom = self.active_workspace_layout();
        let inspector_sig = (
            is_open,
            geom.presentation,
            geom.inspector_width.round() as u32,
        );
        if self.last_inspector_layout_sig != Some(inspector_sig) {
            self.last_inspector_layout_sig = Some(inspector_sig);
            self.invalidate_layout();
        }
        let layout_epoch = self.layout_epoch;
        let view = cx.entity().downgrade();
        let workspace_sensor = gpui::canvas(
            move |bounds, _window, cx| {
                let measured_w = f32::from(bounds.size.width);
                if !measured_w.is_finite() || measured_w <= 0.0 {
                    return;
                }
                cx.defer(move |cx| {
                    let _ = view.update(cx, |app, cx| {
                        if app.layout_epoch != layout_epoch {
                            return;
                        }
                        let changed = app
                            .measured_workspace_width
                            .is_none_or(|prev| (prev - measured_w).abs() > 0.5);
                        if changed {
                            app.measured_workspace_width = Some(measured_w);
                            cx.notify();
                        }
                    });
                });
            },
            |_, _, _, _| {},
        )
        .absolute()
        .inset_0();

        let mut container = div()
            .relative()
            .flex_1()
            .min_w_0()
            .min_h_0()
            .flex()
            .child(workspace_sensor);

        if is_open {
            let inspector = shellumi_ui::motion::enter(
                self.render_unified_inspector(window, cx),
                "inspector-entrance",
                self.desktop.preferences.animations_enabled,
                shellumi_ui::motion::Entrance::Inspector,
            );
            if geom.presentation == crate::ui::layout::InspectorPresentation::FocusedContent {
                container = container.child(
                    div()
                        .flex_1()
                        .min_w_0()
                        .min_h_0()
                        .flex()
                        .flex_col()
                        .child(
                            div()
                                .id("workspace-focused-back-bar")
                                .h(px(36.0))
                                .flex_shrink_0()
                                .px_4()
                                .bg(rgb(MacTheme::SURFACE))
                                .border_b_1()
                                .border_color(rgb(MacTheme::BORDER))
                                .flex()
                                .items_center()
                                .child(
                                    crate::ui::components::AppButton::new(
                                        "workspace-focused-back-btn",
                                        "← Back",
                                        crate::ui::components::ButtonVariant::Ghost,
                                    )
                                    .on_click(cx.listener(
                                        |app, _, _, cx| {
                                            app.inspector_back(cx);
                                        },
                                    )),
                                ),
                        )
                        .child(div().flex_1().min_h_0().w_full().child(inspector))
                        .child(self.transient_notice_slot(cx)),
                );
            } else {
                container = container
                    .child(self.workspace_with_notice(primary, cx))
                    .child(inspector);
            }
        } else {
            container = container.child(div().flex_1().min_w_0().min_h_0().flex().child(primary));
        }

        container
    }
}

fn send_mouse_to_pane(
    pane: &mut TerminalPane,
    button_code: u8,
    position: gpui::Point<gpui::Pixels>,
    pressed: bool,
    motion: bool,
    modifiers: &gpui::Modifiers,
) -> bool {
    let Some(geom) = pane.viewport_geometry else {
        return false;
    };
    let Some((row_1, col_1)) = geom.hit_test_live(f32::from(position.x), f32::from(position.y))
    else {
        return false;
    };
    let modes = *pane.terminal.modes();
    let Some(bytes) = encode_mouse_event(
        button_code,
        row_1,
        col_1,
        pressed,
        motion,
        modifiers,
        &modes,
    ) else {
        return false;
    };
    if let Some(sess) = &pane.session {
        if let Err(crate::session::SessionInputError::Closed) = sess.input(bytes) {
            tracing::warn!(pane_id = pane.id, "Mouse input dropped: session closed");
        }
    }
    true
}

fn handle_terminal_mouse_down(
    app: &mut Shellumi,
    pane_id: u64,
    button_code: u8,
    position: gpui::Point<gpui::Pixels>,
    modifiers: &gpui::Modifiers,
    window: &mut Window,
    cx: &mut Context<Shellumi>,
) {
    if let Some(tab) = app.active_tab_idx.and_then(|i| app.tabs.get_mut(i)) {
        if let Some(p) = tab.panes.iter_mut().find(|p| p.id == pane_id) {
            p.has_unread_bell = false;
            window.focus(&p.focus_handle);
            p.pressed_mouse_button = Some(button_code);
            let sent_remote = send_mouse_to_pane(p, button_code, position, true, false, modifiers);
            if !sent_remote && button_code == 0 {
                if let Some(geom) = p.viewport_geometry {
                    let scroll_y = f32::from(p.scroll.offset().y).min(0.0).abs();
                    let total_rows = p.terminal.scrollback_count() + p.terminal.grid().rows();
                    let (abs_row, col) = geom.hit_test_logical(
                        f32::from(position.x),
                        f32::from(position.y),
                        scroll_y,
                        total_rows,
                    );
                    p.selection = Some(TerminalSelection {
                        start_line: abs_row,
                        start_col: col,
                        end_line: abs_row,
                        end_col: col,
                        rectangular: modifiers.alt,
                    });
                    p.is_selecting = true;
                } else {
                    p.selection = None;
                    p.is_selecting = false;
                }
            }
        }
    }
    cx.notify();
}

fn handle_terminal_mouse_up(
    app: &mut Shellumi,
    pane_id: u64,
    button_code: u8,
    position: gpui::Point<gpui::Pixels>,
    modifiers: &gpui::Modifiers,
    cx: &mut Context<Shellumi>,
) {
    let copy_on_select = app.desktop.preferences.copy_on_select;
    let mut copied_text: Option<String> = None;
    if let Some(tab) = app.active_tab_idx.and_then(|i| app.tabs.get_mut(i)) {
        if let Some(p) = tab.panes.iter_mut().find(|p| p.id == pane_id) {
            p.pressed_mouse_button = None;
            if p.is_selecting && button_code == 0 {
                p.is_selecting = false;
                if let Some(sel) = p.selection {
                    if sel.start_line == sel.end_line && sel.start_col == sel.end_col {
                        p.selection = None;
                    } else if copy_on_select {
                        let text = selected_text_from_terminal(&p.terminal, sel);
                        if !text.is_empty() {
                            copied_text = Some(text);
                        }
                    }
                }
            } else {
                send_mouse_to_pane(p, button_code, position, false, false, modifiers);
            }
        }
    }
    if let Some(text) = copied_text {
        cx.write_to_clipboard(gpui::ClipboardItem::new_string(text));
    }
    cx.notify();
}

fn selection_range_for_abs_row(
    sel: TerminalSelection,
    abs_row: usize,
    cols: usize,
) -> Option<std::ops::Range<usize>> {
    if cols == 0 {
        return None;
    }
    let ((r0, c0), (r1, c1)) = if (sel.start_line, sel.start_col) <= (sel.end_line, sel.end_col) {
        ((sel.start_line, sel.start_col), (sel.end_line, sel.end_col))
    } else {
        ((sel.end_line, sel.end_col), (sel.start_line, sel.start_col))
    };
    if abs_row < r0 || abs_row > r1 {
        return None;
    }
    let (start, end_inclusive) = if sel.rectangular {
        (c0.min(c1), c0.max(c1))
    } else if r0 == r1 {
        (c0, c1)
    } else if abs_row == r0 {
        (c0, cols.saturating_sub(1))
    } else if abs_row == r1 {
        (0, c1)
    } else {
        (0, cols.saturating_sub(1))
    };
    let start = start.min(cols.saturating_sub(1));
    let end_exclusive = (end_inclusive + 1).min(cols);
    (start < end_exclusive).then_some(start..end_exclusive)
}

fn assemble_split_node(
    node: &SplitNode,
    rendered_panes: &mut std::collections::HashMap<u64, gpui::AnyElement>,
) -> gpui::AnyElement {
    match node {
        SplitNode::Leaf(pane_id) => rendered_panes
            .remove(pane_id)
            .unwrap_or_else(|| div().flex_1().into_any_element()),
        SplitNode::Split {
            direction,
            ratio,
            first,
            second,
        } => {
            let r = ratio.clamp(0.15, 0.85);
            let first_el = assemble_split_node(first, rendered_panes);
            let second_el = assemble_split_node(second, rendered_panes);
            match direction {
                SplitDirection::Horizontal => div()
                    .flex()
                    .flex_col()
                    .flex_1()
                    .min_h_0()
                    .min_w_0()
                    .gap_2()
                    .child(
                        div()
                            .h(gpui::relative(r))
                            .w_full()
                            .min_h_0()
                            .min_w_0()
                            .flex()
                            .child(first_el),
                    )
                    .child(
                        div()
                            .h(px(2.0))
                            .w_full()
                            .bg(rgb(MacTheme::BORDER))
                            .flex_shrink_0(),
                    )
                    .child(
                        div()
                            .flex_1()
                            .w_full()
                            .min_h_0()
                            .min_w_0()
                            .flex()
                            .child(second_el),
                    )
                    .into_any_element(),
                SplitDirection::Vertical | SplitDirection::Grid => div()
                    .flex()
                    .flex_row()
                    .flex_1()
                    .min_h_0()
                    .min_w_0()
                    .gap_2()
                    .child(
                        div()
                            .w(gpui::relative(r))
                            .h_full()
                            .min_h_0()
                            .min_w_0()
                            .flex()
                            .child(first_el),
                    )
                    .child(
                        div()
                            .w(px(2.0))
                            .h_full()
                            .bg(rgb(MacTheme::BORDER))
                            .flex_shrink_0(),
                    )
                    .child(
                        div()
                            .flex_1()
                            .h_full()
                            .min_h_0()
                            .min_w_0()
                            .flex()
                            .child(second_el),
                    )
                    .into_any_element(),
            }
        }
    }
}

#[cfg(test)]
mod motion_tests {
    use super::inventory_route_has_motion;

    #[test]
    fn inventory_navigation_animates_without_animating_live_surfaces() {
        for page in [
            "Hosts",
            "Overview",
            "Keychain",
            "Session Logs",
            "Integrations",
            "Workspaces",
        ] {
            assert!(inventory_route_has_motion(page, false));
        }
        for page in [
            "Terminal",
            "SFTP Files",
            "Remote Desktop",
            "Active Transfers",
        ] {
            assert!(!inventory_route_has_motion(page, false));
        }
        assert!(!inventory_route_has_motion("Session Logs", true));
    }
}
