//! Main application rendering.
use super::*;
use crate::ui::{
    icon::{Icon, IconName},
    terminal_chrome::{TERMINAL_INSET, TERMINAL_SPLIT_GAP},
    terminal_tools::{command_button, TerminalTool},
};
use shellumi_ui::components::{
    action_icon::ActionIcon,
    button::{AppButton, ButtonSize, ButtonVariant},
};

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
                app.toggle_terminal_snippets(cx);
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
                app.toggle_sidebar_collapsed(cx);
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
        self.dismiss_inactive_terminal_tools();
        self.sync_terminal_resources(cx);

        if let Some(page) = self.page {
            let body = self.render_desktop_page(page, cx);
            let replay_canvas = page == "Session Logs"
                && self
                    .session_replay_modal
                    .as_ref()
                    .is_some_and(|state| state.active_tab == SessionReplayTab::ReplayPlayer);
            // Sectioned views own their transition below the persistent navigation.
            let body =
                if page == "Settings" || (page == "Integrations" && self.infra_modal.is_some()) {
                    body.into_any_element()
                } else {
                    self.inventory_route_entrance(body, page, replay_canvas)
                };
            let mut container = div().flex().flex_1().min_h_0().overflow_hidden();
            if self.workspace_sidebar_is_available() {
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
            let mut result = self.desktop_overlays(result, cx);
            if let Some(dialog) = self.render_update_dialog(cx) {
                result = result.child(dialog);
            }
            return result;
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
                    return self.session_overlays(root.child(workspace), window, cx);
                }
                let is_sftp = tab.kind == SessionKind::Sftp;
                let is_sftp_dual_pane = is_sftp
                    && tab
                        .sftp_state
                        .as_ref()
                        .is_some_and(|s| s.mode == SftpTabMode::DualPane);
                let show_commands = self.active_terminal_tools_available()
                    && self.terminal_tools_are_open()
                    && self.terminal_tool == TerminalTool::Commands;
                let mut sidebar_commands = None;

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
                    .when(is_sftp_dual_pane, |body| body.gap_3().p_6())
                    .when(
                        !is_sftp_dual_pane && tab.kind != SessionKind::RemoteDesktop,
                        |body| body.gap_1().p(px(TERMINAL_INSET)),
                    );
                if tab.kind != SessionKind::RemoteDesktop {
                    let mut actions_bar = div()
                        .flex()
                        .items_center()
                        .gap_1()
                        .when(is_sftp_dual_pane, |bar| bar.flex_wrap().gap_2());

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

                    if show_commands {
                        actions_bar = actions_bar
                            .child(
                                command_button(
                                    "split-vertical",
                                    Icon::new(IconName::SplitView).size(14.0),
                                    "Split vertical",
                                    ButtonVariant::Ghost,
                                    false,
                                )
                                .on_click(cx.listener(
                                    |app, _, window, cx| {
                                        app.split_pane(SplitDirection::Vertical, window, cx)
                                    },
                                )),
                            )
                            .child(
                                command_button(
                                    "split-horizontal",
                                    Icon::new(IconName::GridView).size(14.0),
                                    "Split horizontal",
                                    ButtonVariant::Ghost,
                                    false,
                                )
                                .on_click(cx.listener(
                                    |app, _, window, cx| {
                                        app.split_pane(SplitDirection::Horizontal, window, cx)
                                    },
                                )),
                            )
                            .when(
                                tab.panes
                                    .get(tab.active_pane_idx)
                                    .is_some_and(|pane| pane.kind == SessionKind::Serial),
                                |toolbar| {
                                    toolbar.child(
                                        command_button(
                                            "reconnect-serial-pane",
                                            Icon::new(IconName::Reconnect).size(14.0),
                                            "Reconnect serial",
                                            ButtonVariant::Ghost,
                                            false,
                                        )
                                        .on_click(
                                            cx.listener(|app, _, window, cx| {
                                                app.reconnect_active_session(window, cx);
                                            }),
                                        ),
                                    )
                                },
                            )
                            .when(tab.panes.len() >= 2, |toolbar| {
                                toolbar.child(
                                    command_button(
                                        "save-terminal-workspace",
                                        Icon::new(IconName::NewWorkspace).size(14.0),
                                        "Save workspace",
                                        ButtonVariant::Ghost,
                                        false,
                                    )
                                    .on_click(cx.listener(
                                        |app, _, _, cx| {
                                            app.save_current_layout_as_workspace(cx);
                                        },
                                    )),
                                )
                            });

                        if tab.panes.len() > 1 {
                            let is_on = self.broadcast_manager.is_enabled();
                            let total = tab.panes.len();
                            let count = total.saturating_sub(
                                tab.panes
                                    .iter()
                                    .filter(|pane| self.broadcast_manager.is_pane_excluded(pane.id))
                                    .count(),
                            );
                            actions_bar = actions_bar
                                .when(is_on, |bar| {
                                    bar.child(
                                        div()
                                            .text_xs()
                                            .text_color(rgb(MacTheme::DANGER))
                                            .child(format!("Broadcast ON ({count}/{total})")),
                                    )
                                })
                                .child(
                                    command_button(
                                        "toggle-broadcast-input",
                                        Icon::new(IconName::RemoteKeyboard).size(14.0),
                                        if is_on {
                                            format!("Broadcast ON ({count}/{total})")
                                        } else {
                                            "Broadcast off".to_string()
                                        },
                                        if is_on {
                                            ButtonVariant::Danger
                                        } else {
                                            ButtonVariant::Ghost
                                        },
                                        is_on,
                                    )
                                    .on_click(cx.listener(
                                        |app, _, _, cx| {
                                            app.toggle_broadcast_mode(cx);
                                        },
                                    )),
                                );
                        }
                    }

                    if is_sftp_dual_pane {
                        body = body.child(
                            crate::ui::terminal_chrome::terminal_header(
                                format!("SFTP · {}", tab.name),
                                "Dual-pane graphical SFTP file manager. Select files to transfer or navigate directories.",
                            )
                            .child(actions_bar),
                        );
                    } else if is_sftp {
                        body = body.child(actions_bar);
                    } else if show_commands {
                        sidebar_commands = Some(actions_bar.flex_col().items_start());
                    }
                    if tab.kind == SessionKind::Telnet
                        || tab
                            .panes
                            .iter()
                            .any(|pane| pane.kind == SessionKind::Telnet)
                    {
                        body = body.child(div()
                            .id("telnet-warning-pill")
                            .flex_shrink_0()
                            .text_xs()
                            .font_weight(FontWeight::BOLD)
                            .text_color(rgb(MacTheme::WARNING))
                            .child("Unencrypted Telnet: passwords and session data travel in cleartext."));
                    }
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

                let use_layout_tree = tab.layout_tree.is_some();
                let mut panes_container = if use_layout_tree {
                    div().min_h_0().min_w_0().flex().flex_1()
                } else {
                    match tab.split {
                        Some(SplitDirection::Grid) => div()
                            .grid()
                            .grid_cols(2)
                            .grid_rows(2)
                            .gap(px(TERMINAL_SPLIT_GAP))
                            .flex_1()
                            .min_h_0()
                            .min_w_0(),
                        Some(SplitDirection::Vertical) => div()
                            .min_h_0()
                            .min_w_0()
                            .flex()
                            .flex_row()
                            .gap(px(TERMINAL_SPLIT_GAP))
                            .flex_1(),
                        Some(SplitDirection::Horizontal) => div()
                            .min_h_0()
                            .min_w_0()
                            .flex()
                            .flex_col()
                            .gap(px(TERMINAL_SPLIT_GAP))
                            .flex_1(),
                        None => div().min_h_0().min_w_0().flex().flex_col().flex_1(),
                    }
                };
                let mut rendered_panes: std::collections::HashMap<u64, gpui::AnyElement> =
                    std::collections::HashMap::new();

                for (pane_idx, pane) in tab.panes.iter().enumerate() {
                    let pane_id = pane.id;
                    let is_active_pane = tab.active_pane_idx == pane_idx;
                    let grid = pane.terminal.grid();

                    let mut pane_el =
                        crate::ui::terminal_chrome::terminal_pane_frame(is_active_pane)
                            .id(("terminal-pane", pane_id))
                            .on_click(cx.listener(move |app, _, _, cx| {
                                if let Some(active_idx) = app.active_tab_idx {
                                    if let Some(tab) = app.tabs.get_mut(active_idx) {
                                        tab.active_pane_idx = pane_idx;
                                        cx.notify();
                                    }
                                }
                            }));

                    let resources = self.render_terminal_resources(pane_id, cx);
                    let has_pane_status = tab.panes.len() > 1
                        || pane.terminal.current_working_directory().is_some()
                        || pane.terminal.last_exit_code().is_some()
                        || pane.terminal.is_recording();
                    let mut pane_info_group = div()
                        .flex()
                        .flex_1()
                        .min_w_0()
                        .overflow_hidden()
                        .items_center()
                        .gap_1();
                    if tab.panes.len() > 1 {
                        pane_info_group = pane_info_group.child(
                            div()
                                .min_w_0()
                                .text_xs()
                                .truncate()
                                .text_color(rgb(if is_active_pane {
                                    MacTheme::ACCENT_BLUE
                                } else {
                                    MacTheme::TEXT_SECONDARY
                                }))
                                .child(pane.name.clone()),
                        );
                    }

                    // Semantic CWD badge
                    if let Some(cwd) = pane.terminal.current_working_directory() {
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
                                .child(div().min_w_0().truncate().child(cwd.to_string())),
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
                    let prompt = pane
                        .terminal
                        .row_text(cursor_row)
                        .and_then(|line| PasswordPromptDetector::detect(&line));
                    if let Some(prompt_match) = &prompt {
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
                                    crate::ui::icon::Icon::new(crate::ui::icon::IconName::Password)
                                        .size(12.0),
                                )
                                .child(format!("Prompt: {:?}", prompt_match.kind)),
                        );
                    }

                    if has_pane_status || prompt.is_some() || resources.is_some() {
                        let palette =
                            terminal_theme::Palette::from(self.desktop.preferences.terminal_theme);
                        let monitored = resources.is_some();
                        // Keep pane identity/status and the transparent monitor in one slim lane.
                        pane_el = pane_el.child(
                            div()
                                .flex_shrink_0()
                                .flex()
                                .items_center()
                                .min_w_0()
                                .gap_1()
                                .px_1()
                                .when(monitored, |row| {
                                    row.h(px(terminal_resources::RESOURCE_LANE_HEIGHT))
                                        .overflow_hidden()
                                        .bg(gpui::rgb(palette.background))
                                })
                                .when(has_pane_status || prompt.is_some(), |row| {
                                    row.child(pane_info_group.when(monitored, |info| {
                                        info.flex_none().max_w(gpui::relative(0.26))
                                    }))
                                })
                                .children(
                                    resources.map(|graphs| div().flex_1().min_w_0().child(graphs)),
                                )
                                .when(pane.terminal.is_recording(), |row| {
                                    let state = if pane.terminal.is_recording_paused() {
                                        "Paused"
                                    } else {
                                        "REC"
                                    };
                                    row.child(
                                        div()
                                            .flex_shrink_0()
                                            .text_xs()
                                            .text_color(rgb(MacTheme::DANGER))
                                            .child(format!(
                                                "{state} {}",
                                                format_duration_hms(
                                                    pane.terminal
                                                        .recording_duration()
                                                        .as_secs_f64(),
                                                )
                                            )),
                                    )
                                }),
                        );
                    }

                    if (show_commands && is_active_pane) || is_sftp {
                        let mut pane_btn_group = div()
                            .flex()
                            .gap_1()
                            .when(!is_sftp, |group| group.flex_col().w_full());
                        let pane_action = |id: gpui::ElementId,
                                           icon: gpui::AnyElement,
                                           title,
                                           variant,
                                           selected| {
                            if is_sftp {
                                AppButton::compact_toolbar(id, icon, title, variant, selected)
                            } else {
                                command_button(id, icon, title, variant, selected)
                            }
                        };
                        let is_recording = pane.terminal.is_recording();
                        let is_rec_paused = pane.terminal.is_recording_paused();
                        let is_rec_input = pane.terminal.is_recording_input_enabled();
                        let record_icon = if is_recording {
                            ActionIcon::Stop.render().into_any_element()
                        } else {
                            Icon::new(IconName::SessionRecord)
                                .size(14.0)
                                .into_any_element()
                        };
                        pane_btn_group = pane_btn_group.child(
                            pane_action(
                                ("toggle-pane-recording", pane_id).into(),
                                record_icon,
                                if is_recording {
                                    "Stop recording"
                                } else {
                                    "Record session"
                                },
                                if is_recording {
                                    ButtonVariant::Danger
                                } else {
                                    ButtonVariant::Ghost
                                },
                                false,
                            )
                            .on_click(cx.listener(
                                move |app, _, _, cx| {
                                    app.toggle_pane_recording(pane_id, cx);
                                    cx.stop_propagation();
                                },
                            )),
                        );
                        if is_recording {
                            pane_btn_group = pane_btn_group
                                .child(
                                    pane_action(
                                        ("pause-pane-recording", pane_id).into(),
                                        if is_rec_paused {
                                            ActionIcon::Play.render().into_any_element()
                                        } else {
                                            div().text_xs().child("Ⅱ").into_any_element()
                                        },
                                        if is_rec_paused {
                                            "Resume recording"
                                        } else {
                                            "Pause recording"
                                        },
                                        ButtonVariant::Ghost,
                                        is_rec_paused,
                                    )
                                    .on_click(cx.listener(
                                        move |app, _, _, cx| {
                                            app.toggle_pause_pane_recording(pane_id, cx);
                                            cx.stop_propagation();
                                        },
                                    )),
                                )
                                .child(
                                    pane_action(
                                        ("toggle-rec-input", pane_id).into(),
                                        Icon::new(IconName::RemoteKeyboard)
                                            .size(14.0)
                                            .into_any_element(),
                                        if is_rec_input {
                                            "Stop recording keystrokes"
                                        } else {
                                            "Record keystrokes"
                                        },
                                        ButtonVariant::Ghost,
                                        is_rec_input,
                                    )
                                    .on_click(cx.listener(
                                        move |app, _, _, cx| {
                                            app.toggle_pane_recording_input(pane_id, cx);
                                            cx.stop_propagation();
                                        },
                                    )),
                                );
                        }

                        pane_btn_group = pane_btn_group.child(
                            pane_action(
                                ("toggle-search", pane_id).into(),
                                Icon::new(IconName::Search).size(14.0).into_any_element(),
                                "Search scrollback",
                                ButtonVariant::Ghost,
                                pane.search_open,
                            )
                            .on_click(cx.listener(
                                move |app, _, _, cx| {
                                    app.toggle_search(pane_id, cx);
                                    cx.stop_propagation();
                                },
                            )),
                        );

                        if tab.panes.len() > 1 && self.broadcast_manager.is_enabled() {
                            let is_excluded = self.broadcast_manager.is_pane_excluded(pane_id);
                            pane_btn_group = pane_btn_group.child(
                                pane_action(
                                    ("toggle-pane-broadcast", pane_id).into(),
                                    Icon::new(IconName::RemoteKeyboard)
                                        .size(14.0)
                                        .into_any_element(),
                                    if is_excluded {
                                        "Include pane in broadcast"
                                    } else {
                                        "Exclude pane from broadcast"
                                    },
                                    ButtonVariant::Ghost,
                                    !is_excluded,
                                )
                                .on_click(cx.listener(
                                    move |app, _, _, cx| {
                                        app.broadcast_manager.toggle_pane_exclusion(pane_id);
                                        cx.notify();
                                        cx.stop_propagation();
                                    },
                                )),
                            );
                        }

                        if tab.panes.len() > 1 {
                            pane_btn_group = pane_btn_group.child(
                                pane_action(
                                    ("close-pane", pane_id).into(),
                                    ActionIcon::Close.render().into_any_element(),
                                    "Close pane",
                                    ButtonVariant::Ghost,
                                    false,
                                )
                                .on_click(cx.listener(
                                    move |app, _, window, cx| {
                                        app.close_pane(pane_id, window, cx);
                                        cx.stop_propagation();
                                    },
                                )),
                            );
                        }
                        if is_sftp {
                            pane_el = pane_el.child(
                                crate::ui::terminal_chrome::terminal_pane_toolbar(None)
                                    .justify_end()
                                    .child(pane_btn_group),
                            );
                        } else if let Some(commands) = sidebar_commands.take() {
                            sidebar_commands = Some(commands.child(pane_btn_group));
                        }
                    }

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
                            .gap_1()
                            .px_1()
                            .py_0p5()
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
                        .p(px(TERMINAL_INSET))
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
                    #[cfg(feature = "monitoring-acceptance")]
                    let observed_viewport = self.terminal_viewport_observer.clone();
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
                                f32::from(bounds.size.width) - 2.0 * TERMINAL_INSET,
                                f32::from(bounds.size.height) - 2.0 * TERMINAL_INSET,
                                width,
                                line_height,
                            );
                            let new_geometry = TerminalViewportGeometry {
                                origin_x: f32::from(bounds.origin.x),
                                origin_y: f32::from(bounds.origin.y),
                                width: f32::from(bounds.size.width),
                                height: f32::from(bounds.size.height),
                                padding: TERMINAL_INSET,
                                cell_width: width.max(4.0),
                                line_height: line_height.max(1.0),
                                rows: dimensions.0,
                                cols: dimensions.1,
                            };
                            #[cfg(feature = "monitoring-acceptance")]
                            observed_viewport.borrow_mut().insert(pane_id, new_geometry);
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
                            panes_container.child(crate::ui::workspace_divider::render_split_tree(
                                tab.id,
                                tree,
                                &mut rendered_panes,
                                &cx.entity().downgrade(),
                            ));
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
                    let session_view =
                        self.render_remote_desktop_session(active_idx, rd_state, window, cx);
                    root.child(
                        self.workspace_with_notice(body.child(session_view).into_any_element(), cx),
                    )
                } else {
                    let tools = self.render_terminal_tools(
                        tab,
                        sidebar_commands,
                        f32::from(viewport.width),
                        cx,
                    );
                    let terminal_body = div()
                        .relative()
                        .flex()
                        .flex_1()
                        .min_w_0()
                        .min_h_0()
                        .child(body.child(panes_container))
                        .children(tools);
                    if self.inspector_coordinator.is_open() {
                        let workspace = self.compose_workspace_with_inspector(
                            terminal_body.into_any_element(),
                            window,
                            cx,
                        );
                        root.child(workspace)
                    } else {
                        root.child(self.workspace_with_notice(terminal_body.into_any_element(), cx))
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
                | "What's New"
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
        let session_view = self.page.is_none()
            && self
                .active_tab_idx
                .and_then(|idx| self.tabs.get(idx))
                .is_some();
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
                (!session_view && self.page != Some("Integrations"))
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
    // Tools are a sibling occluding surface, so a canvas click is always outside.
    if app.terminal_tools_are_open() {
        app.dismiss_terminal_tools();
    }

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
            let paired_press = p.pressed_mouse_button == Some(button_code);
            if paired_press {
                p.pressed_mouse_button = None;
            }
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
            } else if paired_press {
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

/// Exercise the real local-terminal layout, without reaching any remote host.
#[cfg(feature = "monitoring-acceptance")]
#[doc(hidden)]
pub fn verify_compact_terminal_layout(cx: &mut gpui::App) {
    let handle = cx
        .open_window(
            gpui::WindowOptions {
                window_bounds: Some(gpui::WindowBounds::Windowed(gpui::Bounds::centered(
                    None,
                    size(px(800.0), px(560.0)),
                    cx,
                ))),
                ..Default::default()
            },
            |window, cx| cx.new(|cx| Shellumi::new(None, window, cx)),
        )
        .unwrap();
    handle
        .update(cx, |app, window, cx| {
            app.hosts = HostState::Loaded(Vec::new());
            app.open_local_terminal(window, cx);
            app.desktop.message = None;
            app.desktop.notice_exiting = None;
            app.desktop.preferences.animations_enabled = false;
            cx.notify();
        })
        .unwrap();
    let measure = |cx: &mut gpui::App| {
        cx.update_window(handle.into(), |_, window, cx| window.draw(cx).clear())
            .unwrap();
        handle
            .update(cx, |app, window, _| {
                let pane = &app.tabs[app.active_tab_idx.unwrap()].panes[0];
                let geometry = app
                    .terminal_viewport_observer
                    .borrow_mut()
                    .remove(&pane.id)
                    .expect("terminal viewport measured by real renderer");
                let grid = pane.terminal.grid();
                (
                    geometry,
                    f32::from(window.viewport_size().height),
                    (grid.cols(), grid.rows()),
                )
            })
            .unwrap()
    };
    let (idle, window_height, idle_grid) = measure(cx);
    let window_width = handle
        .update(cx, |_, window, _| f32::from(window.viewport_size().width))
        .unwrap();
    assert!(
        window_width - idle.width <= 20.0,
        "live terminal must reclaim the inventory sidebar width"
    );
    assert_eq!(idle.padding, TERMINAL_INSET);
    assert_eq!(
        idle.hit_test_live(
            idle.origin_x + idle.padding + 0.5,
            idle.origin_y + idle.padding + 0.5
        ),
        Some((1, 1)),
        "viewport padding and mouse coordinates must agree"
    );
    assert!(
        window_height - idle.origin_y - idle.height <= 12.0,
        "an idle terminal should reach the bottom of the workspace: {idle:?}, window {window_height}"
    );
    assert!(
        idle.height >= window_height * 0.75,
        "the screen must get most of a normal-height terminal window: {idle:?}, window {window_height}"
    );
    for (index, tool) in [
        TerminalTool::Commands,
        TerminalTool::Snippets,
        TerminalTool::History,
        TerminalTool::Visual,
    ]
    .into_iter()
    .enumerate()
    {
        handle
            .update(cx, |app, _, cx| {
                if index == 0 {
                    let terminal = &mut app.tabs[app.active_tab_idx.unwrap()].panes[0].terminal;
                    terminal.process_str(concat!(
                        "\x1b]133;A;shell=bash;history-scope=12\x07",
                        "\x1b]133;ShellumiHistory;12;ICAgIDEgIHByaW50ZiBsaXZlLWZpeHR1cmUK\x07",
                    ));
                    assert_eq!(
                        terminal.shell_integration().live_history().unwrap(),
                        ["printf live-fixture"]
                    );
                }
                app.open_terminal_tool(tool, cx);
            })
            .unwrap();
        let (open, _, open_grid) = measure(cx);
        assert_eq!(
            idle_grid, open_grid,
            "terminal tools must not resize the PTY grid"
        );
        assert_eq!(
            idle.width, open.width,
            "terminal tools must not change viewport width"
        );
        assert_eq!(
            idle.height, open.height,
            "terminal tools must not change viewport height"
        );
    }
    handle
        .update(cx, |app, window, cx| {
            let pane_id = app.tabs[app.active_tab_idx.unwrap()].panes[0].id;
            let point = gpui::point(px(idle.origin_x + 10.0), px(idle.origin_y + 15.0));
            let modifiers = gpui::Modifiers::default();
            handle_terminal_mouse_down(app, pane_id, 0, point, &modifiers, window, cx);
            handle_terminal_mouse_up(app, pane_id, 0, point, &modifiers, cx);
            assert!(
                !app.terminal_tools_are_open(),
                "a terminal click must dismiss tools"
            );
            assert!(app.tabs[app.active_tab_idx.unwrap()].panes[0]
                .focus_handle
                .is_focused(window));
        })
        .unwrap();
    let (closed, _, closed_grid) = measure(cx);
    assert_eq!(
        idle_grid, closed_grid,
        "closing tools must not resize the PTY grid"
    );
    assert!(
        (idle.width - closed.width).abs() <= 1.0,
        "closing tools must leave the terminal width unchanged"
    );
    handle
        .update(cx, |app, _, cx| {
            app.desktop.message = Some("Fixture notice".into());
            cx.notify();
        })
        .unwrap();
    let (notice, _, _) = measure(cx);
    assert!(
        (idle.height - notice.height - 36.0).abs() < 2.0,
        "an active notice should get its own footer below the screen"
    );
    handle
        .update(cx, |app, window, cx| {
            let tab = app.tabs[app.active_tab_idx.unwrap()].id;
            app.open_terminal_tool(TerminalTool::History, cx);
            app.close_tab(tab, window, cx);
            app.open_local_terminal(window, cx);
            assert_ne!(app.tabs[app.active_tab_idx.unwrap()].id, tab);
            assert!(
                !app.terminal_tools_are_open(),
                "a new terminal must start with tools closed"
            );
            let new_tab = app.tabs[app.active_tab_idx.unwrap()].id;
            app.close_tab(new_tab, window, cx);
            window.remove_window();
        })
        .unwrap();
}

/// Verify split layout changes against measured, live local-terminal viewports.
#[cfg(feature = "monitoring-acceptance")]
#[doc(hidden)]
pub fn verify_workspace_divider_drag(cx: &mut gpui::App) {
    let handle = cx
        .open_window(
            gpui::WindowOptions {
                window_bounds: Some(gpui::WindowBounds::Windowed(gpui::Bounds::centered(
                    None,
                    size(px(860.), px(640.)),
                    cx,
                ))),
                ..Default::default()
            },
            |window, cx| cx.new(|cx| Shellumi::new(None, window, cx)),
        )
        .unwrap();
    handle
        .update(cx, |app, window, cx| {
            app.hosts = HostState::Loaded(Vec::new());
            app.open_local_terminal(window, cx);
            app.desktop.message = None;
            app.desktop.notice_exiting = None;
            app.desktop.preferences.animations_enabled = false;
            for direction in [SplitDirection::Vertical, SplitDirection::Horizontal] {
                let tab = &app.tabs[app.active_tab_idx.unwrap()];
                let request = TerminalSplitRequest {
                    tab_id: tab.id,
                    pane_id: tab.panes[tab.active_pane_idx].id,
                    direction,
                    vault_id: app.active_vault_id.clone(),
                    vault_generation: app.vault_load_generation,
                };
                app.complete_terminal_split(
                    request,
                    None,
                    "Divider fixture".into(),
                    SessionKind::Local,
                    TerminalCommand::configured_local_shell(&app.desktop.preferences.local_shell),
                    None,
                    window,
                    cx,
                );
            }
            assert_eq!(app.tabs[app.active_tab_idx.unwrap()].panes.len(), 3);
        })
        .unwrap();

    let draw = |cx: &mut gpui::App| {
        cx.update_window(handle.into(), |_, window, cx| window.draw(cx).clear())
            .unwrap();
    };
    let geometry = |cx: &mut gpui::App| {
        draw(cx);
        handle
            .update(cx, |app, _, _| {
                let tab = &app.tabs[app.active_tab_idx.unwrap()];
                // The production pane state receives geometry via a deferred
                // resize effect, which has not run inside this synchronous
                // graphical harness update. Read the measured canvas directly.
                let mut observed = app.terminal_viewport_observer.borrow_mut();
                std::array::from_fn::<_, 3, _>(|i| {
                    observed
                        .remove(&tab.panes[i].id)
                        .expect("measured terminal canvas")
                })
            })
            .unwrap()
    };
    let resize = |cx: &mut gpui::App, leading, direction, ratio| {
        handle
            .update(cx, |app, _, cx| {
                crate::ui::workspace_divider::resize_fixture_divider(
                    app, leading, direction, ratio, cx,
                );
            })
            .unwrap();
    };

    let original = geometry(cx);
    resize(cx, [0, 1], SplitDirection::Vertical, 0.63);
    let wider = geometry(cx);
    assert!(wider[0].width > original[0].width + 60.);
    assert!(wider[1].width < original[1].width - 60.);
    resize(cx, [1, 2], SplitDirection::Horizontal, 0.65);
    let resized = geometry(cx);
    assert!(resized[1].height > wider[1].height + 40.);
    assert!(resized[2].height < wider[2].height - 40.);
    assert!((resized[0].width - wider[0].width).abs() <= 1.);
    handle
        .update(cx, |app, window, cx| {
            let tab = &app.tabs[app.active_tab_idx.unwrap()];
            let ids: Vec<_> = tab.panes.iter().map(|pane| pane.id).collect();
            assert!(tab
                .panes
                .iter()
                .all(|pane| pane.session.is_some() && pane.selection.is_none()));
            let captured = crate::actions::workspaces::capture_split_tree(
                tab.layout_tree.as_ref().unwrap(),
                &ids,
            )
            .unwrap();
            let encoded = captured.encode(ids.len()).unwrap();
            assert_eq!(
                shellumi_core::workspace::WorkspaceSplitTree::decode(&encoded, ids.len()).unwrap(),
                Some(captured)
            );
            let id = tab.id;
            app.close_tab(id, window, cx);
            window.remove_window();
        })
        .unwrap();
    println!("WORKSPACE_NESTED_DIVIDERS_DRAG_AND_CAPTURE");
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
