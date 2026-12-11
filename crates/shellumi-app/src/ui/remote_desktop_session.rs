//! Remote desktop session rendering.
use super::*;
use crate::ui::components::{AppButton, ButtonVariant, IconButton};
use crate::ui::icon::{Icon, IconName};
use shellumi_ui::components::{action_icon::ActionIcon, button::ButtonSize};

fn format_network_bytes(bytes: u64) -> String {
    if bytes >= 1024 * 1024 * 1024 {
        format!("{:.2} GB", bytes as f64 / (1024.0 * 1024.0 * 1024.0))
    } else if bytes >= 1024 * 1024 {
        format!("{:.2} MB", bytes as f64 / (1024.0 * 1024.0))
    } else if bytes >= 1024 {
        format!("{:.1} KB", bytes as f64 / 1024.0)
    } else {
        format!("{bytes} B")
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum MenuKind {
    Display,
    Keyboard,
    More,
}

pub(crate) struct RemoteDesktopMenu {
    tab_id: u64,
    kind: MenuKind,
    focus: gpui::FocusHandle,
    _focus_out: gpui::Subscription,
    _window_activation: gpui::Subscription,
}

pub(crate) fn remote_menu_backdrop(id: impl Into<gpui::ElementId>) -> gpui::Stateful<gpui::Div> {
    div().id(id).absolute().inset_0().occlude()
}

impl Shellumi {
    pub(crate) fn rd_menu_blocks_canvas(&self, tab_id: u64) -> bool {
        self.rd_menu
            .as_ref()
            .is_some_and(|menu| menu.tab_id == tab_id)
    }

    pub(crate) fn close_rd_menu(&mut self, cx: &mut Context<Self>) -> bool {
        if self.rd_menu.take().is_some() {
            tracing::trace!("Dismissed remote desktop toolbar menu");
            cx.notify();
            return true;
        }
        false
    }

    fn toggle_rd_menu(
        &mut self,
        tab_id: u64,
        kind: MenuKind,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        if self
            .rd_menu
            .as_ref()
            .is_some_and(|menu| menu.tab_id == tab_id && menu.kind == kind)
        {
            self.close_rd_menu(cx);
            return;
        }
        self.remote_desktop_release_all_for_tab(tab_id);
        let focus = cx.focus_handle();
        let menu_focus = focus.clone();
        let focus_out = cx.on_focus_out(&focus, window, move |app, _, _, cx| {
            if app
                .rd_menu
                .as_ref()
                .is_some_and(|menu| menu.focus == menu_focus)
            {
                app.close_rd_menu(cx);
            }
        });
        let window_activation = cx.observe_window_activation(window, move |app, window, cx| {
            if !window.is_window_active() {
                app.close_rd_menu(cx);
            }
        });
        window.focus(&focus);
        self.rd_menu = Some(RemoteDesktopMenu {
            tab_id,
            kind,
            focus,
            _focus_out: focus_out,
            _window_activation: window_activation,
        });
        tracing::trace!(?kind, "Opened remote desktop toolbar menu");
        cx.notify();
    }

    pub(crate) fn render_remote_desktop_session(
        &self,
        tab_idx: usize,
        state: &RemoteDesktopState,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) -> gpui::Div {
        let tab_id = self
            .tabs
            .get(tab_idx)
            .map(|t| t.id)
            .unwrap_or(tab_idx as u64);
        let is_vnc = state.protocol == RemoteDesktopProtocol::Vnc;
        let is_connected = state.status == RemoteDesktopStatus::Connected;
        let has_desktop = is_connected
            && state.render_image.is_some()
            && self
                .rd_input_controllers
                .get(&tab_id)
                .is_some_and(|controller| {
                    let identity = controller.identity();
                    self.rd_canvas_submitted.get(&tab_id)
                        == Some(&(identity.connection_generation, identity.transport_epoch))
                });
        let can_resize = has_desktop && state.display_control_ready && !state.view_only;

        // 1. Top control toolbar
        let (status_bg, status_color, status_text) = match state.status {
            RemoteDesktopStatus::Connected if has_desktop => (
                rgb(MacTheme::SURFACE_ACTIVE),
                rgb(MacTheme::SUCCESS),
                "Connected".to_string(),
            ),
            RemoteDesktopStatus::Connected => (
                rgb(MacTheme::SURFACE_ACTIVE),
                rgb(MacTheme::ACCENT_BLUE),
                "Waiting for desktop…".to_string(),
            ),
            RemoteDesktopStatus::Connecting => (
                rgb(MacTheme::SURFACE_ACTIVE),
                rgb(MacTheme::ACCENT_BLUE),
                "Connecting…".to_string(),
            ),
            RemoteDesktopStatus::Reconnecting {
                attempt,
                max_attempts,
            } => (
                rgb(MacTheme::SURFACE_ACTIVE),
                rgb(MacTheme::WARNING),
                format!("Reconnecting ({attempt}/{max_attempts})…"),
            ),
            RemoteDesktopStatus::NotConnected => (
                rgb(MacTheme::SURFACE_ACTIVE),
                rgb(MacTheme::TEXT_SECONDARY),
                "Offline".to_string(),
            ),
            RemoteDesktopStatus::Disconnected => (
                rgb(MacTheme::SURFACE_ACTIVE),
                rgb(MacTheme::DANGER),
                "Disconnected".to_string(),
            ),
            RemoteDesktopStatus::Error => (
                rgb(MacTheme::SURFACE_ACTIVE),
                rgb(MacTheme::DANGER),
                "Error".to_string(),
            ),
        };

        let status_pill = div()
            .flex_shrink_0()
            .flex()
            .items_center()
            .gap_1p5()
            .px_2p5()
            .py_1()
            .rounded_md()
            .text_xs()
            .bg(status_bg)
            .text_color(status_color)
            .child(status_text);

        let cad_btn = AppButton::with_icon_sized(
            ("rd-cad", tab_idx),
            "Ctrl+Alt+Del",
            ButtonVariant::Secondary,
            ButtonSize::Sm,
            ActionIcon::Lock,
        )
        .on_click(cx.listener(move |app, _, _, cx| {
            app.remote_desktop_send_shortcut(
                tab_idx,
                shellumi_remote_desktop::RemoteShortcut::CtrlAltDel,
                cx,
            );
        }));

        let win_btn = AppButton::with_icon_sized(
            ("rd-win", tab_idx),
            "Windows key",
            ButtonVariant::Secondary,
            ButtonSize::Sm,
            ActionIcon::Key,
        )
        .on_click(cx.listener(move |app, _, _, cx| {
            app.remote_desktop_send_shortcut(
                tab_idx,
                shellumi_remote_desktop::RemoteShortcut::WinKey,
                cx,
            );
        }));

        let alt_tab_btn = AppButton::with_icon_sized(
            ("rd-alttab", tab_idx),
            "Alt+Tab",
            ButtonVariant::Secondary,
            ButtonSize::Sm,
            ActionIcon::Forward,
        )
        .on_click(cx.listener(move |app, _, _, cx| {
            app.remote_desktop_send_shortcut(
                tab_idx,
                shellumi_remote_desktop::RemoteShortcut::AltTab,
                cx,
            );
        }));

        let clip_btn = if state.view_only {
            AppButton::disabled("Clipboard sharing unavailable in View Only", ButtonSize::Sm)
                .into_any_element()
        } else {
            AppButton::control(
                ("rd-clipboard-toggle", tab_id),
                ButtonVariant::Secondary,
                ButtonSize::Sm,
                state.clipboard_enabled,
            )
            .child(
                Icon::new(IconName::RemoteClipboard)
                    .size(14.0)
                    .active(state.clipboard_enabled),
            )
            .child(if state.clipboard_enabled {
                "Clipboard sharing: On"
            } else {
                "Clipboard sharing: Off"
            })
            .on_click(
                cx.listener(move |app, _, _, cx| app.remote_desktop_toggle_clipboard(tab_id, cx)),
            )
            .into_any_element()
        };

        let send_files_btn = AppButton::with_icon_sized(
            ("rd-send-files", tab_idx),
            "Send files…",
            ButtonVariant::Secondary,
            ButtonSize::Sm,
            ActionIcon::Upload,
        )
        .on_click(cx.listener(move |app, _, _, cx| {
            app.remote_desktop_choose_and_send_files(tab_idx, cx);
        }));

        let audio_label = if !state.enable_audio {
            "Audio Off"
        } else if state.audio_muted {
            "Muted"
        } else if state.audio_active {
            "Audio (active)"
        } else {
            "Audio"
        };

        let mute_btn = AppButton::sized(
            ("rd-audio-mute", tab_idx),
            audio_label,
            ButtonVariant::Secondary,
            ButtonSize::Sm,
        )
        .on_click(cx.listener(move |app, _, _, cx| {
            app.remote_desktop_toggle_mute(tab_idx, cx);
        }));

        let vol_down_btn = AppButton::sized(
            ("rd-vol-down", tab_idx),
            "−",
            ButtonVariant::Secondary,
            ButtonSize::Sm,
        )
        .on_click(cx.listener(move |app, _, _, cx| {
            let current = app
                .tabs
                .get(tab_idx)
                .and_then(|t| t.remote_desktop_state.as_ref())
                .map(|s| s.audio_volume)
                .unwrap_or(100);
            app.remote_desktop_set_volume(tab_idx, current.saturating_sub(10), cx);
        }));

        let vol_label = div()
            .px_1p5()
            .py_1()
            .bg(rgb(MacTheme::SURFACE))
            .text_xs()
            .text_color(rgb(MacTheme::TEXT_PRIMARY))
            .child(format!("{}%", state.audio_volume));

        let vol_up_btn = AppButton::sized(
            ("rd-vol-up", tab_idx),
            "+",
            ButtonVariant::Secondary,
            ButtonSize::Sm,
        )
        .on_click(cx.listener(move |app, _, _, cx| {
            let current = app
                .tabs
                .get(tab_idx)
                .and_then(|t| t.remote_desktop_state.as_ref())
                .map(|s| s.audio_volume)
                .unwrap_or(100);
            app.remote_desktop_set_volume(tab_idx, (current + 10).min(100), cx);
        }));

        let volume_ctrl = div()
            .flex()
            .items_center()
            .child(vol_down_btn)
            .child(vol_label)
            .child(vol_up_btn);

        let mic_label = if !state.enable_microphone {
            "Mic Off"
        } else if state.mic_muted {
            "Mic Muted"
        } else if state.mic_active {
            "Mic (active)"
        } else {
            "Mic"
        };

        let mic_mute_btn = if state.protocol == RemoteDesktopProtocol::Rdp {
            Some(
                AppButton::sized(
                    ("rd-mic-mute", tab_idx),
                    mic_label,
                    ButtonVariant::Secondary,
                    ButtonSize::Sm,
                )
                .on_click(cx.listener(move |app, _, _, cx| {
                    app.remote_desktop_toggle_mic_mute(tab_idx, cx);
                })),
            )
        } else {
            None
        };

        let mic_volume_ctrl =
            if state.protocol == RemoteDesktopProtocol::Rdp && state.enable_microphone {
                let mic_down_btn = AppButton::sized(
                    ("rd-mic-down", tab_idx),
                    "−",
                    ButtonVariant::Secondary,
                    ButtonSize::Sm,
                )
                .on_click(cx.listener(move |app, _, _, cx| {
                    let current = app
                        .tabs
                        .get(tab_idx)
                        .and_then(|t| t.remote_desktop_state.as_ref())
                        .map(|s| s.mic_volume)
                        .unwrap_or(100);
                    app.remote_desktop_set_mic_volume(tab_idx, current.saturating_sub(10), cx);
                }));

                let mic_vol_label = div()
                    .px_1p5()
                    .py_1()
                    .bg(rgb(MacTheme::SURFACE))
                    .text_xs()
                    .text_color(rgb(MacTheme::TEXT_PRIMARY))
                    .child(format!("{}%", state.mic_volume));

                let mic_up_btn = AppButton::sized(
                    ("rd-mic-up", tab_idx),
                    "+",
                    ButtonVariant::Secondary,
                    ButtonSize::Sm,
                )
                .on_click(cx.listener(move |app, _, _, cx| {
                    let current = app
                        .tabs
                        .get(tab_idx)
                        .and_then(|t| t.remote_desktop_state.as_ref())
                        .map(|s| s.mic_volume)
                        .unwrap_or(100);
                    app.remote_desktop_set_mic_volume(tab_idx, (current + 10).min(200), cx);
                }));

                Some(
                    div()
                        .flex()
                        .items_center()
                        .child(mic_down_btn)
                        .child(mic_vol_label)
                        .child(mic_up_btn),
                )
            } else {
                None
            };

        use super::inspector::choices::compact_choices;
        let scaling_modes = compact_choices(
            "rd-scale-modes",
            [
                (RemoteDesktopScaleMode::Fit, "Fit"),
                (RemoteDesktopScaleMode::Original, "Actual Size"),
                (RemoteDesktopScaleMode::Fill, "Fill"),
            ],
            Some(state.scale_mode),
            cx,
            move |app, mode, cx| app.remote_desktop_set_scale_mode(tab_idx, mode, cx),
        );

        let resolutions = compact_choices(
            "rd-display-resolutions",
            [
                ((1920, 1080), "1080p"),
                ((2560, 1440), "1440p"),
                ((3840, 2160), "4K"),
            ],
            Some((state.width, state.height)),
            cx,
            move |app, (width, height), cx| {
                app.remote_desktop_request_resize(tab_idx, width, height, cx)
            },
        );

        let has_measured_viewport = self
            .rd_canvas_measurements
            .get(&tab_id)
            .is_some_and(|m| m.tab_id == tab_id && m.layout_epoch == self.layout_epoch);

        let dynamic_resize_enabled = self
            .tabs
            .get(tab_idx)
            .and_then(|t| t.remote_desktop_state.as_ref())
            .is_some_and(|rd| rd.dynamic_resize_enabled);
        let display_control_ready = self
            .tabs
            .get(tab_idx)
            .and_then(|t| t.remote_desktop_state.as_ref())
            .is_some_and(|rd| rd.display_control_ready);

        let res_match_viewport = if has_measured_viewport {
            AppButton::with_icon_sized(
                ("rd-res-viewport", tab_id),
                "Match Viewport",
                ButtonVariant::Secondary,
                ButtonSize::Sm,
                ActionIcon::Refresh,
            )
            .on_click(cx.listener(move |app, _, _, cx| {
                app.remote_desktop_match_viewport(tab_id, cx);
            }))
            .into_any_element()
        } else {
            AppButton::disabled("Waiting for layout…", ButtonSize::Sm).into_any_element()
        };

        let auto_resize = compact_choices(
            "rd-auto-resize",
            [(false, "Off"), (true, "On")],
            Some(dynamic_resize_enabled),
            cx,
            move |app, _, cx| app.remote_desktop_toggle_dynamic_resize(tab_id, cx),
        );

        let res_indicator = if state.display_control_ready {
            div()
                .flex()
                .items_center()
                .gap_1()
                .px_2()
                .py_1()
                .rounded_sm()
                .bg(rgb(MacTheme::SURFACE_ACTIVE))
                .text_xs()
                .text_color(rgb(MacTheme::TEXT_PRIMARY))
                .child(format!("⚡ {}×{} (Dynamic)", state.width, state.height))
        } else {
            div()
                .flex()
                .items_center()
                .gap_1()
                .px_2()
                .py_1()
                .rounded_sm()
                .bg(rgb(MacTheme::SURFACE))
                .text_xs()
                .text_color(rgb(MacTheme::TEXT_TERTIARY))
                .child(format!("🖥️ {}×{}", state.width, state.height))
        };

        let drive_controls = || {
            (!is_vnc).then(|| {
                let (choose, clear) = if self.can_change_remote_desktop_share(tab_id) {
                    (
                        AppButton::with_icon_sized(
                            ("rd-shared-drive", tab_idx),
                            "Choose local folder…",
                            ButtonVariant::Secondary,
                            ButtonSize::Sm,
                            ActionIcon::Folder,
                        )
                        .on_click(cx.listener(move |app, _, _, cx| {
                            app.close_rd_menu(cx);
                            app.remote_desktop_choose_shared_folder(tab_id, cx);
                        }))
                        .into_any_element(),
                        AppButton::with_icon_sized(
                            ("rd-clear-shared-drive", tab_idx),
                            "Clear shared folder",
                            ButtonVariant::Ghost,
                            ButtonSize::Sm,
                            ActionIcon::Close,
                        )
                        .on_click(cx.listener(move |app, _, _, cx| {
                            app.remote_desktop_clear_shared_folder(tab_id, cx)
                        }))
                        .into_any_element(),
                    )
                } else {
                    (
                        AppButton::disabled("Choose local folder…", ButtonSize::Sm)
                            .into_any_element(),
                        AppButton::disabled("Clear shared folder", ButtonSize::Sm)
                            .into_any_element(),
                    )
                };
                div()
                    .flex()
                    .flex_col()
                    .gap_2()
                    .child(choose)
                    .child(clear)
                    .child(
                        div()
                            .text_xs()
                            .text_color(rgb(MacTheme::TEXT_SECONDARY))
                            .child(self.remote_desktop_shared_folder_status(tab_id)),
                    )
            })
        };

        let interaction_mode = compact_choices(
            "rd-interaction-mode",
            [(false, "Interactive"), (true, "View Only")],
            Some(state.view_only),
            cx,
            move |app, _, cx| app.remote_desktop_toggle_view_only(tab_idx, cx),
        );

        let is_fs = window.is_fullscreen();
        let telemetry_open = self
            .inspector_coordinator
            .active()
            .is_some_and(|inspector| {
                inspector.target
                    == crate::ui::inspector::coordinator::InspectorTarget::Session(Some(tab_id))
            });
        let fs_btn = IconButton::styled(
            ("rd-fullscreen", tab_idx),
            Icon::new(IconName::Fullscreen)
                .size(18.0)
                .active(is_fs)
                .into_any_element(),
            if is_fs {
                "Exit fullscreen"
            } else {
                "Fullscreen"
            },
            ButtonVariant::Ghost,
            is_fs,
        )
        .on_click(cx.listener(move |app, _, window, cx| {
            app.close_rd_menu(cx);
            window.toggle_fullscreen();
            app.invalidate_layout();
            cx.notify();
        }));

        let diag_btn = IconButton::styled(
            ("rd-diagnostics", tab_idx),
            Icon::new(IconName::SessionTelemetry)
                .size(18.0)
                .active(telemetry_open)
                .into_any_element(),
            "Session telemetry",
            ButtonVariant::Ghost,
            telemetry_open,
        )
        .on_click(cx.listener(move |app, _, _, cx| {
            if let Some(index) = app.tabs.iter().position(|tab| tab.id == tab_id) {
                app.close_rd_menu(cx);
                app.toggle_session_inspector(index, cx);
            }
        }));

        let is_reconnecting = matches!(state.status, RemoteDesktopStatus::Reconnecting { .. });
        let disc_btn =
            if is_connected || state.status == RemoteDesktopStatus::Connecting || is_reconnecting {
                IconButton::styled(
                    ("rd-disconnect", tab_idx),
                    Icon::new(IconName::Disconnect)
                        .size(18.0)
                        .into_any_element(),
                    if is_reconnecting {
                        "Cancel reconnect"
                    } else if state.status == RemoteDesktopStatus::Connecting {
                        "Cancel connection"
                    } else {
                        "Disconnect"
                    },
                    ButtonVariant::Danger,
                    false,
                )
                .on_click(cx.listener(move |app, _, _, cx| {
                    if let Some(idx) = app.tabs.iter().position(|tab| tab.id == tab_id) {
                        app.close_rd_menu(cx);
                        app.remote_desktop_disconnect(idx, cx);
                    }
                }))
            } else {
                IconButton::styled(
                    ("rd-reconnect", tab_idx),
                    Icon::new(IconName::Reconnect).size(18.0).into_any_element(),
                    if state.status == RemoteDesktopStatus::NotConnected {
                        "Connect"
                    } else {
                        "Reconnect"
                    },
                    ButtonVariant::Primary,
                    false,
                )
                .on_click(cx.listener(move |app, _, window, cx| {
                    if let Some(idx) = app.tabs.iter().position(|tab| tab.id == tab_id) {
                        app.remote_desktop_reconnect(idx, window, cx);
                    }
                }))
            };

        let action_note = state
            .last_action_note
            .as_ref()
            .filter(|note| note.as_str() != "Connection initiated")
            .map(|note| {
                div()
                    .px_2()
                    .py_0p5()
                    .rounded_sm()
                    .bg(rgb(MacTheme::SURFACE_ACTIVE))
                    .text_xs()
                    .text_color(rgb(MacTheme::ACCENT_BLUE))
                    .child(note.clone())
            });

        // Use a tab-scoped menu handle to keep focus and input local.
        let menu = self
            .rd_menu
            .as_ref()
            .filter(|menu| menu.tab_id == tab_id && has_desktop);
        let display_open = menu.is_some_and(|menu| menu.kind == MenuKind::Display);
        let display_menu_btn = IconButton::styled(
            ("rd-menu-display-btn", tab_idx),
            Icon::new(IconName::DisplayResolution)
                .size(16.0)
                .active(display_open)
                .into_any_element(),
            "Display settings",
            ButtonVariant::Ghost,
            display_open,
        )
        .on_click(cx.listener(move |app, _, window, cx| {
            app.toggle_rd_menu(tab_id, MenuKind::Display, window, cx);
        }));

        let keyboard_open = menu.is_some_and(|menu| menu.kind == MenuKind::Keyboard);
        let keyboard_menu_btn = IconButton::styled(
            ("rd-menu-keyboard-btn", tab_idx),
            Icon::new(IconName::RemoteKeyboard)
                .size(16.0)
                .active(keyboard_open)
                .into_any_element(),
            "Keyboard and shortcuts",
            ButtonVariant::Ghost,
            keyboard_open,
        )
        .on_click(cx.listener(move |app, _, window, cx| {
            app.toggle_rd_menu(tab_id, MenuKind::Keyboard, window, cx);
        }));

        let more_open = menu.is_some_and(|menu| menu.kind == MenuKind::More);
        let more_menu_btn = IconButton::styled(
            ("rd-menu-more-btn", tab_idx),
            Icon::new(IconName::More)
                .size(16.0)
                .active(more_open)
                .into_any_element(),
            "More session actions",
            ButtonVariant::Ghost,
            more_open,
        )
        .on_click(cx.listener(move |app, _, window, cx| {
            app.toggle_rd_menu(tab_id, MenuKind::More, window, cx);
        }));

        let backdrop = |id| {
            remote_menu_backdrop((id, tab_idx))
                .on_mouse_up(
                    gpui::MouseButton::Right,
                    cx.listener(|app, _, _, cx| {
                        cx.stop_propagation();
                        app.close_rd_menu(cx);
                    }),
                )
                .on_mouse_up(
                    gpui::MouseButton::Middle,
                    cx.listener(|app, _, _, cx| {
                        cx.stop_propagation();
                        app.close_rd_menu(cx);
                    }),
                )
                .on_click(cx.listener(|app, _, _, cx| {
                    app.close_rd_menu(cx);
                }))
                .on_key_down(cx.listener(|app, event: &gpui::KeyDownEvent, _, cx| {
                    if event.keystroke.key == "escape" {
                        cx.stop_propagation();
                        app.close_rd_menu(cx);
                    }
                }))
        };
        let panel = |id, focus: &gpui::FocusHandle, width: f32| {
            div()
                .id((id, tab_idx))
                .track_focus(focus)
                .absolute()
                .top(px(4.0))
                .right(px(8.0))
                .w_full()
                .max_w(px(width))
                .max_h(gpui::relative(0.98))
                .overflow_y_scroll()
                .rounded(px(MacTheme::PANEL_RADIUS))
                .bg(rgb(MacTheme::SURFACE))
                .border_1()
                .border_color(rgb(MacTheme::BORDER))
                .p_3()
                .shadow_lg()
                .flex()
                .flex_col()
                .gap_2()
                .on_click(cx.listener(|_, _, _, cx| cx.stop_propagation()))
        };

        let display_menu_popover = menu
            .filter(|menu| menu.kind == MenuKind::Display)
            .map(|menu| {
                backdrop("rd-display-popover-backdrop").child(
                    panel("rd-display-popover", &menu.focus, 280.0)
                        .child(
                            div()
                                .text_xs()
                                .font_weight(FontWeight::BOLD)
                                .text_color(rgb(MacTheme::TEXT_SECONDARY))
                                .child("SCALING MODE"),
                        )
                        .child(scaling_modes)
                        .children(if !is_vnc {
                            Some(
                                div()
                                    .flex()
                                    .flex_col()
                                    .gap_1p5()
                                    .child(div().h(px(1.0)).bg(rgb(MacTheme::SEPARATOR)))
                                    .child(
                                        div()
                                            .text_xs()
                                            .font_weight(FontWeight::BOLD)
                                            .text_color(rgb(MacTheme::TEXT_SECONDARY))
                                            .child("DISPLAY RESOLUTION"),
                                    )
                                    .child(res_indicator)
                                    .children(can_resize.then(|| {
                                        div()
                                            .flex()
                                            .flex_col()
                                            .gap_1()
                                            .child(resolutions)
                                            .child(res_match_viewport)
                                            .child(div().text_xs().child(
                                                if display_control_ready {
                                                    "Auto-resize"
                                                } else {
                                                    "Auto-resize (waiting for server)"
                                                },
                                            ))
                                            .child(auto_resize)
                                    }))
                                    .children((!can_resize).then(|| {
                                        div()
                                            .text_xs()
                                            .text_color(rgb(MacTheme::TEXT_SECONDARY))
                                            .child(if state.view_only {
                                                "Display resizing is unavailable in view-only mode."
                                            } else {
                                                "Server display resizing is unavailable."
                                            })
                                    }))
                                    .children(
                                        self.rd_resize_state
                                            .get(&tab_id)
                                            .and_then(|resize| {
                                                resize
                                                    .in_flight
                                                    .map(|request| {
                                                        format!(
                                                            "Requesting {} × {}…",
                                                            request.dimensions.0,
                                                            request.dimensions.1
                                                        )
                                                    })
                                                    .or_else(|| resize.last_error.clone())
                                            })
                                            .map(|message| div().text_xs().child(message)),
                                    ),
                            )
                        } else {
                            None
                        })
                        .child(div().h(px(1.0)).bg(rgb(MacTheme::SEPARATOR)))
                        .child(
                            div()
                                .text_xs()
                                .font_weight(FontWeight::BOLD)
                                .text_color(rgb(MacTheme::TEXT_SECONDARY))
                                .child("INTERACTION MODE"),
                        )
                        .child(interaction_mode),
                )
            });

        let keyboard_menu_popover =
            menu.filter(|menu| menu.kind == MenuKind::Keyboard)
                .map(|menu| {
                    backdrop("rd-keyboard-popover-backdrop").child(
                        panel("rd-keyboard-popover", &menu.focus, 235.0)
                            .child(
                                div()
                                    .text_xs()
                                    .font_weight(FontWeight::BOLD)
                                    .text_color(rgb(MacTheme::TEXT_SECONDARY))
                                    .child("REMOTE KEY SHORTCUTS"),
                            )
                            .child(cad_btn)
                            .child(win_btn)
                            .child(alt_tab_btn)
                            .child(div().h(px(1.0)).bg(rgb(MacTheme::SEPARATOR)))
                            .child(
                                div()
                                    .text_xs()
                                    .font_weight(FontWeight::BOLD)
                                    .text_color(rgb(MacTheme::TEXT_SECONDARY))
                                    .child("CLIPBOARD"),
                            )
                            .child(clip_btn),
                    )
                });

        let more_menu_popover = menu.filter(|menu| menu.kind == MenuKind::More).map(|menu| {
            backdrop("rd-more-popover-backdrop").child(
                panel("rd-more-popover", &menu.focus, 280.0)
                            .children(if !is_vnc {
                                Some(
                                    div()
                                        .flex()
                                        .flex_col()
                                        .gap_2p5()
                                        .child(
                                            div()
                                                .text_xs()
                                                .font_weight(FontWeight::BOLD)
                                                .text_color(rgb(MacTheme::TEXT_SECONDARY))
                                                .child("FILE & DRIVE REDIRECTION"),
                                        )
                                        .children((state.clipboard_enabled && !state.view_only).then_some(send_files_btn))
                                        .children((!state.clipboard_enabled && !state.view_only).then(|| div().text_xs().child("Turn on Clipboard sharing to send files.")))
                                        .children(drive_controls())
                                        .child(div().h(px(1.0)).bg(rgb(MacTheme::SEPARATOR)))
                                        .child(
                                            div()
                                                .text_xs()
                                                .font_weight(FontWeight::BOLD)
                                                .text_color(rgb(MacTheme::TEXT_SECONDARY))
                                                .child("AUDIO OUTPUT"),
                                        )
                                        .child(if state.enable_audio {
                                            div()
                                                .flex()
                                                .items_center()
                                                .gap_2()
                                                .child(mute_btn)
                                                .child(volume_ctrl)
                                        } else {
                                            div()
                                                .text_xs()
                                                .text_color(rgb(MacTheme::TEXT_SECONDARY))
                                                .child(if self.shared_rdp_selections.contains_key(&tab_id) {
                                                    "Audio redirection is unavailable in shared RDP sessions."
                                                } else {
                                                    "For a saved host, open Edit → Advanced Settings → Audio Redirection, then save and reconnect. Windows creates the Remote Audio device when redirection is negotiated."
                                                })
                                        }),
                                )
                            } else {
                                Some(
                                    div()
                                        .text_xs()
                                        .text_color(rgb(MacTheme::TEXT_SECONDARY))
                                        .child("File transfer, drive sharing, and audio redirection are not supported over baseline VNC/RFB."),
                                )
                            })
                            .children(if !is_vnc && mic_mute_btn.is_some() {
                                Some(
                                    div()
                                        .flex()
                                        .flex_col()
                                        .gap_1p5()
                                        .child(div().h(px(1.0)).bg(rgb(MacTheme::SEPARATOR)))
                                        .child(
                                            div()
                                                .text_xs()
                                                .font_weight(FontWeight::BOLD)
                                                .text_color(rgb(MacTheme::TEXT_SECONDARY))
                                                .child("MICROPHONE INPUT"),
                                        )
                                        .child(
                                            div()
                                                .flex()
                                                .items_center()
                                                .gap_2()
                                                .children(mic_mute_btn)
                                                .children(mic_volume_ctrl),
                                        ),
                                )
                            } else {
                                None
                            }),
            )
        });

        let toolbar = div()
            .min_h(px(40.0))
            .flex_shrink_0()
            .px_3()
            .py_1()
            .flex()
            .flex_wrap()
            .gap_2()
            .min_w_0()
            .items_center()
            .justify_between()
            .bg(rgb(MacTheme::SURFACE))
            .border_b_1()
            .border_color(rgb(MacTheme::BORDER))
            .child(
                div()
                    .flex()
                    .items_center()
                    .gap_2()
                    .min_w_0()
                    .flex_wrap()
                    .child(status_pill)
                    .children(has_desktop.then_some(action_note).flatten()),
            )
            .child(
                div()
                    .flex()
                    .items_center()
                    .gap_1p5()
                    .min_w_0()
                    .flex_wrap()
                    .children(has_desktop.then_some(display_menu_btn))
                    .children(has_desktop.then_some(keyboard_menu_btn))
                    .children(has_desktop.then_some(more_menu_btn))
                    .children(has_desktop.then_some(fs_btn))
                    .child(diag_btn)
                    .child(disc_btn),
            );

        fn spec_row(label: &'static str, val: &str) -> gpui::Div {
            div()
                .flex()
                .items_center()
                .justify_between()
                .py_1()
                .px_2p5()
                .rounded_sm()
                .bg(rgb(MacTheme::SURFACE_ACTIVE))
                .child(
                    div()
                        .text_xs()
                        .text_color(rgb(MacTheme::TEXT_SECONDARY))
                        .child(label),
                )
                .child(
                    div()
                        .text_xs()
                        .font_weight(FontWeight::MEDIUM)
                        .text_color(rgb(MacTheme::TEXT_PRIMARY))
                        .child(val.to_string()),
                )
        }

        let diagnostics_overlay = if state.show_diagnostics {
            Some(
                div()
                    .absolute()
                    .top_3()
                    .right_3()
                    .w(px(340.0))
                    .p_3()
                    .rounded_lg()
                    .bg(rgba(0x161922f0))
                    .border_1()
                    .border_color(rgb(MacTheme::BORDER))
                    .shadow_lg()
                    .flex()
                    .flex_col()
                    .gap_2()
                    .child(
                        div()
                            .flex()
                            .items_center()
                            .justify_between()
                            .child(
                                div()
                                    .flex()
                                    .items_center()
                                    .gap_1p5()
                                    .text_xs()
                                    .font_weight(FontWeight::BOLD)
                                    .text_color(rgb(MacTheme::TEXT_PRIMARY))
                                    .child(
                                        crate::ui::icon::Icon::new(
                                            crate::ui::icon::IconName::Diagnostics,
                                        )
                                        .size(14.0),
                                    )
                                    .child("Live Protocol Diagnostics"),
                            )
                            .child(
                                div()
                                    .id(("close-diag", tab_idx))
                                    .px_1p5()
                                    .py_0p5()
                                    .rounded_sm()
                                    .text_xs()
                                    .text_color(rgb(MacTheme::TEXT_SECONDARY))
                                    .cursor_pointer()
                                    .hover(|s| s.text_color(rgb(MacTheme::TEXT_PRIMARY)))
                                    .on_click(cx.listener(move |app, _, _, cx| {
                                        app.remote_desktop_toggle_diagnostics(tab_idx, cx);
                                    }))
                                    .child(
                                        crate::ui::icon::Icon::new(
                                            crate::ui::icon::IconName::Disconnect,
                                        )
                                        .size(12.0),
                                    ),
                            ),
                    )
                    .child(div().h(px(1.0)).bg(rgb(MacTheme::SEPARATOR)))
                    .child(
                        div()
                            .flex()
                            .flex_col()
                            .gap_1()
                            .child(spec_row(
                                "Protocol Engine",
                                if is_vnc {
                                    "Native RFB 3.8"
                                } else {
                                    "IronRDP 10.x"
                                },
                            ))
                            .child(spec_row("Endpoint", &state.target))
                            .child(spec_row(
                                "Live Frame Rate",
                                &state
                                    .fps
                                    .map(|f| format!("{f} FPS"))
                                    .unwrap_or_else(|| "Unmeasured (awaiting frames)".into()),
                            ))
                            .child(spec_row(
                                "RTT Latency",
                                &state
                                    .latency_ms
                                    .map(|l| format!("{l} ms"))
                                    .unwrap_or_else(|| "Unmeasured".into()),
                            ))
                            .child(spec_row(
                                "Data Received",
                                &format_network_bytes(state.metrics.bytes_received()),
                            ))
                            .child(spec_row(
                                "Data Sent",
                                &format_network_bytes(state.metrics.bytes_sent()),
                            ))
                            .child(spec_row(
                                "Frames Decoded",
                                &state.metrics.frames_decoded().to_string(),
                            ))
                            .child(spec_row(
                                "Decode Duration",
                                &state
                                    .metrics
                                    .avg_decode_ms()
                                    .map(|d| format!("{d:.2} ms"))
                                    .unwrap_or_else(|| "—".into()),
                            ))
                            .child(spec_row(
                                "Geometry",
                                &format!(
                                    "{}×{} @ {}bpp",
                                    state.width, state.height, state.color_depth
                                ),
                            ))
                            .child(spec_row(
                                "Security Policy",
                                if state.tls_strict {
                                    "Strict TLS (Verified)"
                                } else {
                                    "TOFU (Pinned Fingerprint)"
                                },
                            ))
                            .child(spec_row(
                                "Control Mode",
                                if state.view_only {
                                    "View-Only"
                                } else {
                                    "Interactive"
                                },
                            ))
                            .child(spec_row(
                                "Audio Redirection",
                                if !state.enable_audio {
                                    "Disabled"
                                } else if state.audio_muted {
                                    "Muted (Output Silenced)"
                                } else if state.audio_active {
                                    "Active (Streaming via RDPSND)"
                                } else {
                                    "Idle (Awaiting Stream)"
                                },
                            ))
                            .child(spec_row(
                                "Audio Output",
                                &if state.enable_audio {
                                    let fmt = state.audio_format.as_deref().unwrap_or("PCM");
                                    format!(
                                        "{} {}Hz {}ch ({}%)",
                                        fmt,
                                        state.audio_sample_rate,
                                        state.audio_channels,
                                        state.audio_volume
                                    )
                                } else {
                                    "—".into()
                                },
                            ))
                            .child(spec_row(
                                "Audio Data Recv",
                                &format_network_bytes(state.audio_bytes_received),
                            ))
                            .child(spec_row(
                                "Display Resizing (MS-RDPEDISP)",
                                if state.display_control_ready {
                                    "Active (Dynamic Layout Negotiated)"
                                } else if is_vnc {
                                    "Not Supported (VNC Protocol)"
                                } else {
                                    "Negotiating / Fixed Resolution"
                                },
                            ))
                            .child(spec_row(
                                "Max Desktop Area",
                                &state
                                    .max_monitor_area
                                    .map(|a| format!("{a} px²"))
                                    .unwrap_or_else(|| "Standard (Single Monitor)".into()),
                            ))
                            .child(spec_row(
                                "Drive Redirection (RDPDR)",
                                &self.remote_desktop_shared_folder_status(tab_id),
                            ))
                            .child(spec_row(
                                "Drive I/O (Read / Write)",
                                &format!(
                                    "{} / {} ({} ops)",
                                    format_network_bytes(state.drive_bytes_read),
                                    format_network_bytes(state.drive_bytes_written),
                                    state.drive_operations_count
                                ),
                            ))
                            .child(spec_row(
                                "Microphone (MS-RDPEAI)",
                                if is_vnc {
                                    "Not Supported (VNC Protocol)"
                                } else if !state.enable_microphone {
                                    "Disabled"
                                } else if state.mic_muted {
                                    "Muted (Input Silenced)"
                                } else if state.mic_active {
                                    "Active (Recording via AUDIO_INPUT)"
                                } else {
                                    "Ready (Awaiting Stream)"
                                },
                            ))
                            .child(spec_row(
                                "Microphone Input Format",
                                &if state.enable_microphone {
                                    let fmt = state.mic_format.as_deref().unwrap_or("PCM 16-bit");
                                    format!(
                                        "{} {}Hz {}ch (Gain: {}%)",
                                        fmt,
                                        state.mic_sample_rate,
                                        state.mic_channels,
                                        state.mic_volume
                                    )
                                } else {
                                    "—".into()
                                },
                            ))
                            .child(spec_row(
                                "Microphone Data Sent",
                                &format!(
                                    "{} ({} packets)",
                                    format_network_bytes(state.mic_bytes_sent),
                                    state.mic_packets_sent
                                ),
                            )),
                    ),
            )
        } else {
            None
        };

        if state.status == RemoteDesktopStatus::NotConnected && self.focus.is_focused(window) {
            use gpui::Focusable as _;
            let input = state
                .username_input
                .as_ref()
                .filter(|input| !is_vnc && input.read(cx).value().trim().is_empty())
                .or(state.password_input.as_ref());
            if let Some(input) = input {
                let focus = input.read(cx).focus_handle(cx);
                window.focus(&focus);
            }
        }

        let viewport = match state.status {
            RemoteDesktopStatus::Connected => self
                .render_remote_desktop_canvas(tab_idx, state, cx)
                .into_any_element(),
            RemoteDesktopStatus::NotConnected
            | RemoteDesktopStatus::Connecting
            | RemoteDesktopStatus::Reconnecting { .. } => {
                let is_connecting = matches!(
                    state.status,
                    RemoteDesktopStatus::Connecting | RemoteDesktopStatus::Reconnecting { .. }
                );
                let (status_badge_bg, status_badge_color, status_badge_text) = match state.status {
                    RemoteDesktopStatus::Connecting => (
                        rgb(MacTheme::SURFACE_ACTIVE),
                        rgb(MacTheme::ACCENT_BLUE),
                        "Connecting…".to_string(),
                    ),
                    RemoteDesktopStatus::Reconnecting {
                        attempt,
                        max_attempts,
                    } => (
                        rgb(MacTheme::SURFACE_ACTIVE),
                        rgb(MacTheme::WARNING),
                        format!("Reconnecting ({attempt}/{max_attempts})…"),
                    ),
                    _ => (
                        rgb(MacTheme::SURFACE_ACTIVE),
                        rgb(MacTheme::TEXT_SECONDARY),
                        "○ Not Connected".to_string(),
                    ),
                };
                div()
                    .flex_1()
                    .min_h_0()
                    .id(("rd-connection-scroll", tab_id))
                    .overflow_y_scroll()
                    .flex()
                    .flex_col()
                    .items_center()
                    .justify_center()
                    .p_3()
                    .bg(rgb(MacTheme::CONTENT_BG))
                    .on_key_down(cx.listener(move |app, event: &gpui::KeyDownEvent, window, cx| {
                        if let Some(idx) = app.tabs.iter().position(|tab| tab.id == tab_id) {
                            match event.keystroke.key.as_str() {
                                "enter" if !is_connecting => {
                                    cx.stop_propagation();
                                    app.remote_desktop_reconnect(idx, window, cx);
                                }
                                "tab" if !is_connecting => {
                                    cx.stop_propagation();
                                    if event.keystroke.modifiers.shift {
                                        window.focus_prev();
                                    } else {
                                        window.focus_next();
                                    }
                                }
                                "escape" => {
                                    cx.stop_propagation();
                                    app.remote_desktop_disconnect(idx, cx);
                                }
                                _ => {}
                            }
                        }
                    }))
                    .child(
                        div()
                            .w_full()
                            .max_w(px(460.0))
                            .flex_shrink_0()
                            .p_6()
                            .rounded_xl()
                            .bg(rgb(MacTheme::SURFACE))
                            .border_1()
                            .border_color(rgb(MacTheme::BORDER))
                            .shadow_lg()
                            .flex()
                            .flex_col()
                            .gap_4()
                            .child(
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
                                            .items_center()
                                            .gap_3()
                                            .child(Icon::new(IconName::DisplayResolution).size(28.0).into_any_element())
                                            .child(
                                                div()
                                                    .flex()
                                                    .flex_col()
                                                    .child(
                                                        div()
                                                            .text_base()
                                                            .font_weight(FontWeight::BOLD)
                                                            .text_color(rgb(MacTheme::TEXT_PRIMARY))
                                                            .child(format!(
                                                                "{} ({})",
                                                                state.host_name,
                                                                if is_vnc { "VNC / RFB" } else { "RDP Session" }
                                                            )),
                                                    )
                                                    .child(
                                                        div()
                                                            .text_xs()
                                                            .text_color(rgb(MacTheme::TEXT_SECONDARY))
                                                            .child(state.target.clone()),
                                                    ),
                                            ),
                                    )
                                    .child(
                                        div()
                                            .flex_shrink_0()
                                            .px_2p5()
                                            .py_1()
                                            .rounded_md()
                                            .text_xs()
                                            .font_weight(FontWeight::SEMIBOLD)
                                            .bg(status_badge_bg)
                                            .text_color(status_badge_color)
                                            .child(status_badge_text),
                                    ),
                            )
                            .children(state.status_message.clone().map(|message| {
                                div().text_sm().text_color(rgb(MacTheme::TEXT_SECONDARY)).child(message)
                            }))
                            .children((!is_connecting).then(||
                                div()
                                    .p_3()
                                    .rounded_md()
                                    .bg(rgb(MacTheme::INPUT_BG))
                                    .border_1()
                                    .border_color(rgb(MacTheme::BORDER))
                                    .flex()
                                    .flex_col()
                                    .gap_2()
                                    .child(
                                        div()
                                            .text_xs()
                                            .font_weight(FontWeight::SEMIBOLD)
                                            .text_color(rgb(MacTheme::TEXT_PRIMARY))
                                            .child("Authentication Credentials"),
                                    )
                                    .child(
                                        div()
                                            .flex()
                                            .flex_col()
                                            .gap_2()
                                            .children(state.username_input.as_ref().map(|input| {
                                                div()
                                                    .flex()
                                                    .flex_col()
                                                    .gap_1()
                                                    .child(
                                                        div()
                                                            .text_xs()
                                                            .text_color(rgb(MacTheme::TEXT_SECONDARY))
                                                            .child(if is_vnc {
                                                                "Username (required for Apple Remote Desktop / macOS, optional for VNC)"
                                                            } else {
                                                                "Username (e.g. Administrator)"
                                                            }),
                                                    )
                                                    .child(input.clone())
                                            }))
                                            .children(if !is_vnc {
                                                state.domain_input.as_ref().map(|input| {
                                                    div()
                                                        .flex()
                                                        .flex_col()
                                                        .gap_1()
                                                        .child(
                                                            div()
                                                                .text_xs()
                                                                .text_color(rgb(MacTheme::TEXT_SECONDARY))
                                                                .child("Domain (optional)"),
                                                        )
                                                        .child(input.clone())
                                                })
                                            } else {
                                                None
                                            })
                                            .children(state.password_input.as_ref().map(|input| {
                                                div()
                                                    .flex()
                                                    .flex_col()
                                                    .gap_1()
                                                    .child(
                                                        div()
                                                            .text_xs()
                                                            .text_color(rgb(MacTheme::TEXT_SECONDARY))
                                                            .child(if is_vnc {
                                                                "Password (macOS user password or VNC password)"
                                                            } else {
                                                                "Password (held in memory for this session only)"
                                                            }),
                                                    )
                                                    .child(input.clone())
                                            })),
                                    )
                            ))
                            .children(if is_connecting { None } else { drive_controls() })
                            .child(
                                div()
                                    .flex()
                                    .items_center()
                                    .justify_end()
                                    .gap_2()
                                    .mt_2()
                                    .child(
                                        AppButton::control(
                                            ("rd-connect-center", tab_idx),
                                            if is_connecting { ButtonVariant::Secondary } else { ButtonVariant::Primary },
                                            ButtonSize::Md,
                                            false,
                                        )
                                        .tab_index(0)
                                        .on_click(cx.listener(move |app, _, window, cx| {
                                                if let Some(idx) = app.tabs.iter().position(|tab| tab.id == tab_id) {
                                                    if is_connecting {
                                                        app.remote_desktop_disconnect(idx, cx);
                                                    } else {
                                                        app.remote_desktop_reconnect(idx, window, cx);
                                                    }
                                                }
                                            }))
                                            .child(if is_connecting { "Cancel" } else { "Connect" }),
                                    ),
                            ),
                    )
                    .into_any_element()
            }
            RemoteDesktopStatus::Disconnected | RemoteDesktopStatus::Error => {
                let is_err = state.status == RemoteDesktopStatus::Error || state.error.is_some();
                div()
                    .flex_1()
                    .min_h_0()
                    .id(("rd-connection-scroll", tab_id))
                    .overflow_y_scroll()
                    .flex()
                    .flex_col()
                    .items_center()
                    .p_3()
                    .bg(rgb(MacTheme::CONTENT_BG))
                    .child(
                        div()
                            .w_full()
                            .max_w(px(520.0))
                            .flex_shrink_0()
                            .p_6()
                            .rounded_xl()
                            .bg(rgb(MacTheme::SURFACE))
                            .border_1()
                            .border_color(rgb(MacTheme::BORDER))
                            .shadow_lg()
                            .flex()
                            .flex_col()
                            .items_center()
                            .gap_3()
                            .child(div().text_2xl().child(if is_err { "⚠" } else { "○" }))
                            .child(
                                div()
                                    .text_base()
                                    .font_weight(FontWeight::BOLD)
                                    .text_color(if is_err {
                                        rgb(MacTheme::DANGER)
                                    } else {
                                        rgb(MacTheme::TEXT_PRIMARY)
                                    })
                                    .child(if is_err {
                                        "Connection Error"
                                    } else {
                                        "Session Disconnected"
                                    }),
                            )
                            .child(
                                div()
                                    .text_xs()
                                    .text_color(rgb(MacTheme::TEXT_SECONDARY))
                                    .child(if let Some(err) = &state.error {
                                        format!(
                                            "Failed to connect to {} ({}): {err}",
                                            state.host_name, state.target
                                        )
                                    } else {
                                        format!(
                                            "Session to {} ({}) has ended.",
                                            state.host_name, state.target
                                        )
                                    }),
                            )
                            .children(if let Some(err) = &state.error {
                                if !is_vnc && err.contains("Another user connected") {
                                    Some(
                                        div()
                                            .w_full()
                                            .p_3()
                                            .rounded_md()
                                            .border_1()
                                            .border_color(rgb(MacTheme::BORDER))
                                            .bg(rgb(MacTheme::SURFACE_ACTIVE))
                                            .text_sm()
                                            .text_color(rgb(MacTheme::TEXT_PRIMARY))
                                            .child("Windows ended this session because another connection took over. Close any competing Remote Desktop client or check the Windows session policy, then reconnect manually. Automatic retries are stopped."),
                                    )
                                } else if !is_vnc && (err.contains("authentication rejected") || err.contains("CredSSP")) {
                                    Some(
                                        div()
                                            .w_full()
                                            .p_2p5()
                                            .rounded_md()
                                            .bg(rgb(MacTheme::SURFACE_ACTIVE))
                                            .border_1()
                                            .border_color(rgb(MacTheme::BORDER))
                                            .flex()
                                            .flex_col()
                                            .gap_1()
                                            .child(
                                                div()
                                                    .text_xs()
                                                    .font_weight(FontWeight::SEMIBOLD)
                                                    .text_color(rgb(MacTheme::TEXT_PRIMARY))
                                                    .child("💡 Troubleshooting Windows NLA Authentication"),
                                            )
                                            .child(
                                                div()
                                                    .text_xs()
                                                    .text_color(rgb(MacTheme::TEXT_SECONDARY))
                                                    .child(
                                                        "1. Passwords are required for NLA (blank passwords are prohibited by Windows policy).\n\
                                                         2. Verify the account is permitted in Windows Settings → Remote Desktop → User accounts.\n\
                                                         3. For a local Windows account, try setting Domain to '.' or the remote PC's computer name."
                                                    ),
                                            ),
                                    )
                                } else if is_vnc && (err.contains("Authentication rejected") || err.contains("security types")) {
                                    Some(
                                        div()
                                            .w_full()
                                            .p_2p5()
                                            .rounded_md()
                                            .bg(rgb(MacTheme::SURFACE_ACTIVE))
                                            .border_1()
                                            .border_color(rgb(MacTheme::BORDER))
                                            .flex()
                                            .flex_col()
                                            .gap_1()
                                            .child(
                                                div()
                                                    .text_xs()
                                                    .font_weight(FontWeight::SEMIBOLD)
                                                    .text_color(rgb(MacTheme::TEXT_PRIMARY))
                                                    .child("💡 Troubleshooting macOS Screen Sharing"),
                                            )
                                            .child(
                                                div()
                                                    .text_xs()
                                                    .text_color(rgb(MacTheme::TEXT_SECONDARY))
                                                    .child(
                                                        "macOS default ARD authentication requires standard VNC password access.\n\
                                                         On target Mac: System Settings → General → Sharing → Screen Sharing (i) → Computer Settings… → enable 'VNC viewers may control screen with password'."
                                                    ),
                                            ),
                                    )
                                } else {
                                    None
                                }
                            } else {
                                None
                            })
                            .children(drive_controls())
                            .child(
                                div()
                                    .flex()
                                    .items_center()
                                    .gap_2()
                                    .mt_2()
                                    .child(
                                        AppButton::control(
                                            ("rd-reconnect-center", tab_idx),
                                            ButtonVariant::Primary,
                                            ButtonSize::Md,
                                            false,
                                        )
                                        .tab_index(0)
                                        .on_click(cx.listener(move |app, _, window, cx| {
                                                if let Some(idx) = app.tabs.iter().position(|tab| tab.id == tab_id) {
                                                    app.remote_desktop_reconnect(idx, window, cx);
                                                }
                                            }))
                                            .child(
                                                div()
                                                    .flex()
                                                    .items_center()
                                                    .gap_1p5()
                                                    .child(
                                                        crate::ui::icon::Icon::new(
                                                            crate::ui::icon::IconName::Reconnect,
                                                        )
                                                        .size(14.0),
                                                    )
                                                    .child("Reconnect Session"),
                                            ),
                                    )
                                    .child(
                                        AppButton::control(
                                            ("rd-edit-creds-center", tab_idx),
                                            ButtonVariant::Secondary,
                                            ButtonSize::Md,
                                            false,
                                        )
                                        .tab_index(0)
                                        .on_click(cx.listener(move |app, _, _, cx| {
                                                if let Some(idx) = app.tabs.iter().position(|tab| tab.id == tab_id) {
                                                    app.remote_desktop_edit_credentials(idx, cx);
                                                }
                                            }))
                                            .child(
                                                div()
                                                    .flex()
                                                    .items_center()
                                                    .gap_1p5()
                                                    .child(
                                                        crate::ui::icon::Icon::new(
                                                            crate::ui::icon::IconName::Edit,
                                                        )
                                                        .size(14.0),
                                                    )
                                                    .child("Edit Credentials"),
                                            ),
                                    ),
                            ),
                    )
                    .into_any_element()
            }
        };

        let transfer_inspector = self
            .tabs
            .get(tab_idx)
            .and_then(|t| self.rd_transfers.get(&t.id))
            .and_then(|jobs| jobs.last())
            .map(|job| {
                let dir_label = match job.direction {
                    shellumi_remote_desktop::TransferDirection::Upload => "Upload",
                    shellumi_remote_desktop::TransferDirection::Download => "Download",
                };
                let (phase_label, phase_color) = match job.phase {
                    crate::RdTransferPhase::Transferring => {
                        ("Transferring", rgb(MacTheme::ACCENT_BLUE))
                    }
                    crate::RdTransferPhase::Completed => ("Completed", rgb(MacTheme::SUCCESS)),
                    crate::RdTransferPhase::Failed => ("Failed", rgb(MacTheme::DANGER)),
                    crate::RdTransferPhase::Cancelled => ("Cancelled", rgb(0xf2c94c)),
                };
                let tid = job.transfer_id;
                let is_active = job.phase == crate::RdTransferPhase::Transferring;
                let can_copy = job.phase == crate::RdTransferPhase::Completed
                    && job.direction == shellumi_remote_desktop::TransferDirection::Download
                    && job.target_dir.is_some();

                div()
                    .w_full()
                    .px_3()
                    .py_1p5()
                    .bg(rgb(MacTheme::SIDEBAR_BG))
                    .border_t_1()
                    .border_color(rgb(MacTheme::BORDER))
                    .flex()
                    .items_center()
                    .justify_between()
                    .gap_2()
                    .child(
                        div()
                            .flex()
                            .items_center()
                            .gap_2()
                            .text_xs()
                            .child(
                                div()
                                    .font_weight(FontWeight::SEMIBOLD)
                                    .text_color(phase_color)
                                    .child(format!("{dir_label} · {phase_label}")),
                            )
                            .child(
                                div()
                                    .text_color(rgb(MacTheme::TEXT_SECONDARY))
                                    .child(format!(
                                        "{} file(s) · {} / {} bytes",
                                        job.file_count, job.bytes_transferred, job.total_bytes
                                    )),
                            ),
                    )
                    .child(
                        div()
                            .flex()
                            .items_center()
                            .gap_1p5()
                            .children(if is_active {
                                Some(
                                    div()
                                        .id(("rd-transfer-cancel", tab_idx))
                                        .px_2()
                                        .py_0p5()
                                        .rounded_sm()
                                        .bg(rgb(0x4a2020))
                                        .text_xs()
                                        .text_color(rgb(0xffffff))
                                        .cursor_pointer()
                                        .on_click(cx.listener(move |app, _, _, cx| {
                                            app.remote_desktop_cancel_transfer(tab_idx, tid, cx);
                                        }))
                                        .child("Cancel"),
                                )
                            } else {
                                None
                            })
                            .children(if can_copy {
                                Some(
                                    div()
                                        .id(("rd-transfer-copy", tab_idx))
                                        .px_2()
                                        .py_0p5()
                                        .rounded_sm()
                                        .bg(rgb(MacTheme::SURFACE_ACTIVE))
                                        .text_xs()
                                        .text_color(rgb(MacTheme::TEXT_PRIMARY))
                                        .cursor_pointer()
                                        .on_click(cx.listener(move |app, _, _, cx| {
                                            app.remote_desktop_copy_transfer_to_clipboard(
                                                tab_idx, tid, cx,
                                            );
                                        }))
                                        .child("Copy Files"),
                                )
                            } else {
                                None
                            }),
                    )
            });

        let content_container = div()
            .flex()
            .flex_col()
            .flex_1()
            .min_w_0()
            .min_h_0()
            .overflow_hidden()
            .relative()
            .child(viewport)
            .children(diagnostics_overlay)
            .children(display_menu_popover)
            .children(keyboard_menu_popover)
            .children(more_menu_popover);

        div()
            .flex_1()
            .min_h_0()
            .flex()
            .flex_col()
            .bg(rgb(MacTheme::CONTENT_BG))
            .children(is_connected.then_some(toolbar))
            .child(content_container)
            .children(transfer_inspector)
    }
}
