//! Remote desktop session rendering.
use super::*;
use crate::ui::components::{AppButton, ButtonVariant, IconButton};
use crate::ui::icon::{Icon, IconName};
use shellumi_ui::components::{
    action_icon::ActionIcon, button::ButtonSize, range_slider::RangeSlider, side_panel,
};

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
pub(crate) enum RemoteDesktopTool {
    Display,
    Input,
    Devices,
    Telemetry,
}

impl RemoteDesktopTool {
    const ALL: [(Self, &'static str, IconName); 4] = [
        (Self::Display, "Display", IconName::DisplayResolution),
        (
            Self::Input,
            "Keyboard and clipboard",
            IconName::RemoteKeyboard,
        ),
        (
            Self::Devices,
            "Devices and transfers",
            IconName::RemoteAudio,
        ),
        (
            Self::Telemetry,
            "Session telemetry",
            IconName::SessionTelemetry,
        ),
    ];
}

impl Shellumi {
    fn active_remote_desktop_tools(&self) -> Option<(u64, Option<RemoteDesktopTool>)> {
        if self.page.is_some() {
            return None;
        }
        let tab = self.tabs.get(self.active_tab_idx?)?;
        Some((tab.id, tab.remote_desktop_state.as_ref()?.tools_tab))
    }

    pub(crate) fn set_remote_desktop_tools(
        &mut self,
        tab_id: u64,
        next: Option<RemoteDesktopTool>,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        let Some((active, previous)) = self.active_remote_desktop_tools() else {
            return;
        };
        if active != tab_id || previous == next {
            return;
        }
        if previous.is_none() && next.is_some() {
            self.remote_desktop_release_all_for_tab(tab_id);
            window.focus(&self.side_panel_focus);
        } else if next.is_none() && self.side_panel_focus.contains_focused(window, cx) {
            if let Some(focus) = self.rd_focus_handles.get(&tab_id) {
                window.focus(focus);
            } else {
                window.focus(&self.focus);
            }
        }
        if let Some(state) = self
            .active_tab_idx
            .and_then(|index| self.tabs.get_mut(index))
            .and_then(|tab| tab.remote_desktop_state.as_mut())
        {
            state.tools_tab = next;
            tracing::trace!(open = next.is_some(), "Changed remote desktop side panel");
            cx.notify();
        }
    }

    pub(crate) fn render_remote_desktop_tools_toggle(
        &self,
        cx: &mut Context<Self>,
    ) -> Option<gpui::Stateful<gpui::Div>> {
        let (tab_id, selected) = self.active_remote_desktop_tools()?;
        let next = selected.is_none().then_some(RemoteDesktopTool::Display);
        Some(
            AppButton::compact_toolbar(
                "toggle-remote-desktop-tools",
                Icon::new(IconName::SplitView).size(14.0),
                if selected.is_some() {
                    "Hide remote desktop tools"
                } else {
                    "Show remote desktop tools"
                },
                ButtonVariant::Ghost,
                selected.is_some(),
            )
            .tab_index(0)
            .on_click(cx.listener(move |app, _, window, cx| {
                app.set_remote_desktop_tools(tab_id, next, window, cx);
            })),
        )
    }

    fn render_remote_desktop_pan_tools(
        &self,
        tab_id: u64,
        cx: &Context<Self>,
    ) -> Option<gpui::Div> {
        let tx = self.rd_canvas_transform_for_tab(tab_id)?;
        if f64::from(tx.frame_size.0) <= tx.viewport_size.0
            && f64::from(tx.frame_size.1) <= tx.viewport_size.1
        {
            return None;
        }
        let mut controls = div().flex().items_center().gap_1();
        for (index, (icon, label, dx, dy)) in [
            (ActionIcon::Left, "Pan left", -120.0, 0.0),
            (ActionIcon::Up, "Pan up", 0.0, -120.0),
            (ActionIcon::Down, "Pan down", 0.0, 120.0),
            (ActionIcon::Right, "Pan right", 120.0, 0.0),
        ]
        .into_iter()
        .enumerate()
        {
            controls = controls.child(
                AppButton::compact_toolbar(
                    ("rd-side-pan", index),
                    icon.render(),
                    label,
                    ButtonVariant::Secondary,
                    false,
                )
                .on_click(cx.listener(move |app, _, _, cx| {
                    if app.active_remote_desktop_tools()
                        != Some((tab_id, Some(RemoteDesktopTool::Display)))
                    {
                        return;
                    }
                    let Some(tx) = app.rd_canvas_transform_for_tab(tab_id) else {
                        return;
                    };
                    if app
                        .active_tab_idx
                        .and_then(|index| app.tabs.get(index))
                        .and_then(|tab| tab.remote_desktop_state.as_ref())
                        .is_some_and(|rd| rd.scale_mode == RemoteDesktopScaleMode::Original)
                    {
                        let pan = app.rd_pan_state.entry(tab_id).or_default();
                        *pan = shellumi_remote_desktop::PanState {
                            x: pan.x + dx,
                            y: pan.y + dy,
                        }
                        .clamped(tx.viewport_size, tx.frame_size);
                        cx.notify();
                    }
                })),
            );
        }
        Some(
            div()
                .flex()
                .flex_col()
                .gap_1()
                .child(div().text_xs().child("Pan desktop"))
                .child(controls),
        )
    }

    fn render_remote_desktop_drive_tools(
        &self,
        tab_idx: usize,
        tab_id: u64,
        is_vnc: bool,
        cx: &Context<Self>,
    ) -> Option<gpui::Div> {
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
                    AppButton::disabled("Choose local folder…", ButtonSize::Sm).into_any_element(),
                    AppButton::disabled("Clear shared folder", ButtonSize::Sm).into_any_element(),
                )
            };
            div()
                .flex()
                .flex_col()
                .gap_2()
                .child(choose)
                .child(clear)
                .children(
                    self.remote_desktop_can_reconnect_with_folder(tab_id)
                        .then(|| {
                            AppButton::with_icon_sized(
                                ("rd-reconnect-with-folder", tab_idx),
                                "Reconnect with folder",
                                ButtonVariant::Secondary,
                                ButtonSize::Sm,
                                ActionIcon::Refresh,
                            )
                            .on_click(cx.listener(
                                move |app, _, window, cx| {
                                    app.remote_desktop_reconnect_with_folder(tab_id, window, cx);
                                },
                            ))
                        }),
                )
                .child(
                    div()
                        .text_xs()
                        .text_color(rgb(MacTheme::TEXT_SECONDARY))
                        .child(self.remote_desktop_shared_folder_status(tab_id)),
                )
        })
    }

    fn render_remote_desktop_tools(
        &self,
        tab_idx: usize,
        state: &RemoteDesktopState,
        window: &Window,
        cx: &mut Context<Self>,
    ) -> Option<gpui::Stateful<gpui::Div>> {
        let selected = state.tools_tab?;
        let tab_id = self.tabs.get(tab_idx)?.id;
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

        // Live session controls, mounted only in the floating side panel.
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

        let audio_icon = if state.audio_muted || !state.enable_audio {
            IconName::RemoteAudioMuted
        } else {
            IconName::RemoteAudio
        };
        let mic_icon = if state.mic_muted || !state.enable_microphone {
            IconName::RemoteMicrophoneMuted
        } else {
            IconName::RemoteMicrophone
        };
        let output_controls = state.enable_audio.then(|| {
            let button = IconButton::styled(
                ("rd-volume-mute", tab_id),
                Icon::new(audio_icon).size(16.0).into_any_element(),
                if state.audio_muted {
                    "Unmute sound"
                } else {
                    "Mute sound"
                },
                ButtonVariant::Ghost,
                state.audio_muted,
            )
            .on_click(cx.listener(move |app, _, _, cx| {
                if let Some(index) = app.tabs.iter().position(|tab| tab.id == tab_id) {
                    app.remote_desktop_toggle_mute(index, cx);
                }
            }));
            let app = cx.entity().downgrade();
            let slider = RangeSlider::new(
                ("rd-volume", tab_id),
                state.audio_volume,
                100,
                state.audio_muted,
                move |volume, _, cx| {
                    let _ = app.update(cx, |app, cx| {
                        if app.active_remote_desktop_tools()
                            == Some((tab_id, Some(RemoteDesktopTool::Devices)))
                        {
                            if let Some(index) = app.tabs.iter().position(|tab| tab.id == tab_id) {
                                app.remote_desktop_set_volume(index, volume, cx);
                            }
                        }
                    });
                },
            );
            div()
                .w_full()
                .flex()
                .items_center()
                .gap_2()
                .child(button)
                .child(slider)
        });
        // Starting microphone capture is a saved host opt-in. This menu only
        // mutes or adjusts gain in a session whose microphone is already enabled.
        let microphone_controls = (state.enable_microphone && !state.view_only).then(|| {
            let button = IconButton::styled(
                ("rd-microphone-mute", tab_id),
                Icon::new(mic_icon).size(16.0).into_any_element(),
                if state.mic_muted {
                    "Unmute microphone"
                } else {
                    "Mute microphone"
                },
                ButtonVariant::Ghost,
                state.mic_muted,
            )
            .on_click(cx.listener(move |app, _, _, cx| {
                if let Some(index) = app.tabs.iter().position(|tab| tab.id == tab_id) {
                    app.remote_desktop_toggle_mic_mute(index, cx);
                }
            }));
            let app = cx.entity().downgrade();
            let slider = RangeSlider::new(
                ("rd-microphone-gain", tab_id),
                state.mic_volume,
                100,
                state.mic_muted,
                move |volume, _, cx| {
                    let _ = app.update(cx, |app, cx| {
                        if app.active_remote_desktop_tools()
                            == Some((tab_id, Some(RemoteDesktopTool::Devices)))
                        {
                            if let Some(index) = app.tabs.iter().position(|tab| tab.id == tab_id) {
                                app.remote_desktop_set_mic_volume(index, volume, cx);
                            }
                        }
                    });
                },
            );
            div()
                .w_full()
                .flex()
                .items_center()
                .gap_2()
                .child(button)
                .child(slider)
        });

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

        let interaction_mode = compact_choices(
            "rd-interaction-mode",
            [(false, "Interactive"), (true, "View Only")],
            Some(state.view_only),
            cx,
            move |app, _, cx| app.remote_desktop_toggle_view_only(tab_idx, cx),
        );

        let is_fs = window.is_fullscreen();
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
            window.toggle_fullscreen();
            app.invalidate_layout();
            cx.notify();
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
                .on_click(cx.listener(move |app, _, window, cx| {
                    app.close_tab(tab_id, window, cx);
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

        let panel_group = || div().flex().flex_col().gap_2().w_full().min_w_0();
        let display_controls = || {
            panel_group()
                .child(
                    div()
                        .text_xs()
                        .font_weight(FontWeight::BOLD)
                        .text_color(rgb(MacTheme::TEXT_SECONDARY))
                        .child("SCALING MODE"),
                )
                .child(scaling_modes)
                .children(
                    (state.scale_mode == RemoteDesktopScaleMode::Original)
                        .then(|| self.render_remote_desktop_pan_tools(tab_id, cx))
                        .flatten(),
                )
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
                                    .child(div().text_xs().child(if display_control_ready {
                                        "Auto-resize"
                                    } else {
                                        "Auto-resize (waiting for server)"
                                    }))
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
                                                    request.dimensions.0, request.dimensions.1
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
                .child(interaction_mode)
        };

        let keyboard_controls = || {
            panel_group()
                .child(
                    div()
                        .text_xs()
                        .font_weight(FontWeight::BOLD)
                        .child("Remote key shortcuts"),
                )
                .child(cad_btn)
                .child(win_btn)
                .child(alt_tab_btn)
                .child(div().h(px(1.0)).bg(rgb(MacTheme::SEPARATOR)))
                .child(
                    div()
                        .text_xs()
                        .font_weight(FontWeight::BOLD)
                        .child("Clipboard"),
                )
                .child(clip_btn)
        };

        let menu_heading = |title| {
            div()
                .text_xs()
                .font_weight(FontWeight::SEMIBOLD)
                .text_color(rgb(MacTheme::TEXT_SECONDARY))
                .child(title)
        };
        let device_status = |title, status, unavailable_icon: Option<IconName>| {
            div()
                .flex()
                .w_full()
                .min_w_0()
                .justify_between()
                .items_center()
                .gap_2()
                .child(
                    div()
                        .flex()
                        .items_center()
                        .gap_1p5()
                        .children(unavailable_icon.map(|icon| Icon::new(icon).size(16.0)))
                        .child(menu_heading(title)),
                )
                .child(
                    div()
                        .text_xs()
                        .text_color(rgb(MacTheme::TEXT_SECONDARY))
                        .child(status),
                )
        };
        let device_hint = |message| {
            div()
                .text_xs()
                .text_color(rgb(MacTheme::TEXT_SECONDARY))
                .child(message)
        };
        let device_controls = || {
            let body = panel_group();
            let shared = self.shared_rdp_selections.contains_key(&tab_id);
            let audio_status = if !state.enable_audio {
                "Off"
            } else if state.audio_muted {
                "Muted"
            } else if state.audio_active {
                "Playing"
            } else {
                "Waiting for audio"
            };
            let microphone_status = if !state.enable_microphone {
                "Off"
            } else if state.mic_muted {
                "Muted"
            } else if state.mic_active {
                "Sending audio"
            } else {
                "Waiting for server"
            };
            body
                    .child(menu_heading("Files and shared folder"))
                    .children((state.clipboard_enabled && !state.view_only).then_some(send_files_btn))
                    .children((!state.clipboard_enabled && !state.view_only).then(|| device_hint("Turn on Clipboard sharing to send files.")))
                    .children(self.render_remote_desktop_drive_tools(tab_idx, tab_id, is_vnc, cx))
                    .child(div().h(px(1.0)).bg(rgb(MacTheme::SEPARATOR)))
                    .child(
                        div().flex().flex_col().gap_1()
                            .child(device_status("Audio output", audio_status, (!state.enable_audio).then_some(audio_icon)))
                            .children(output_controls)
                            .children((!state.enable_audio).then(|| device_hint(if shared {
                                "Audio redirection is unavailable in shared RDP sessions."
                            } else {
                                "Enable Audio Redirection in the host’s Advanced Settings, then reconnect."
                            })))
                    )
                    .child(div().h(px(1.0)).bg(rgb(MacTheme::SEPARATOR)))
                    .child(
                        div().flex().flex_col().gap_1()
                            .child(device_status("Microphone input", microphone_status, (!state.enable_microphone).then_some(mic_icon)))
                            .children(microphone_controls)
                            .children((!state.enable_microphone).then(|| device_hint(if shared {
                                "Microphone redirection is unavailable in shared RDP sessions."
                            } else {
                                "Off by default. To share your microphone, enable it in the host’s Advanced Settings and reconnect."
                            })))
                    )
        };

        fn spec_row(label: &'static str, value: &str) -> gpui::Div {
            div()
                .min_w_0()
                .flex()
                .flex_col()
                .gap_0p5()
                .px_2()
                .py_1()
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
                        .truncate()
                        .child(value.to_string()),
                )
        }

        let diagnostics = || {
            panel_group()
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
                .when(!is_vnc, |panel| {
                    panel.child(spec_row(
                        "TLS policy",
                        if state.tls_strict {
                            "Verify certificate"
                        } else {
                            "Pinned fingerprint"
                        },
                    ))
                })
                .child(spec_row(
                    "Clipboard",
                    if state.view_only {
                        "Unavailable in View Only"
                    } else if state.clipboard_enabled {
                        "On"
                    } else {
                        "Off"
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
                .when(!is_vnc, |panel| {
                    panel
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
                })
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
                .when(!is_vnc, |panel| {
                    panel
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
                            if !state.enable_microphone {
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
                        ))
                        .child(spec_row(
                            "Shared drive",
                            if state.drive_mounted {
                                state.drive_name.as_deref().unwrap_or("Mounted")
                            } else {
                                "Not mounted"
                            },
                        ))
                })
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
                    .rounded_md()
                    .flex()
                    .flex_col()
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

        Some({
            let mut tabs = div()
                .flex()
                .items_center()
                .gap_1()
                .min_w_0()
                .flex_shrink_0();
            for (index, (tool, label, icon)) in RemoteDesktopTool::ALL.into_iter().enumerate() {
                if is_vnc && tool == RemoteDesktopTool::Devices {
                    continue;
                }
                tabs = tabs.child(
                    AppButton::compact_toolbar(
                        ("rd-side-tab", index),
                        Icon::new(icon).size(14.0),
                        label,
                        ButtonVariant::Ghost,
                        selected == tool,
                    )
                    .tab_index(0)
                    .on_click(cx.listener(move |app, _, window, cx| {
                        app.set_remote_desktop_tools(tab_id, Some(tool), window, cx);
                    })),
                );
            }
            let (title, content) = match selected {
                RemoteDesktopTool::Display if has_desktop => ("Display", display_controls()),
                RemoteDesktopTool::Input if has_desktop => {
                    ("Keyboard and clipboard", keyboard_controls())
                }
                RemoteDesktopTool::Devices if !is_vnc => (
                    "Devices and transfers",
                    div()
                        .flex()
                        .flex_col()
                        .gap_2()
                        .children(has_desktop.then(device_controls))
                        .children(transfer_inspector),
                ),
                RemoteDesktopTool::Telemetry => ("Session telemetry", diagnostics()),
                _ => (
                    "Session tools",
                    div()
                        .text_xs()
                        .child("Controls are available once the desktop is ready."),
                ),
            };
            side_panel::overlay(
                ("remote-desktop-tools", tab_id),
                f32::from(window.viewport_size().width),
            )
            .track_focus(&self.side_panel_focus)
            .key_context("RemoteDesktopTools")
            .on_any_mouse_down(cx.listener(move |app, _, window, cx| {
                if app
                    .rd_focus_handles
                    .get(&tab_id)
                    .is_some_and(|focus| focus.is_focused(window))
                {
                    app.remote_desktop_release_all_for_tab(tab_id);
                    window.focus(&app.side_panel_focus);
                }
                cx.stop_propagation();
            }))
            .on_key_down(
                cx.listener(move |app, event: &gpui::KeyDownEvent, window, cx| {
                    if event.keystroke.key == "escape" {
                        app.set_remote_desktop_tools(tab_id, None, window, cx);
                        cx.stop_propagation();
                    }
                }),
            )
            .child(
                tabs.child(div().flex_1()).child(
                    AppButton::compact_toolbar(
                        "close-remote-desktop-tools",
                        ActionIcon::Close.render(),
                        "Hide remote desktop tools",
                        ButtonVariant::Ghost,
                        false,
                    )
                    .tab_index(0)
                    .on_click(cx.listener(move |app, _, window, cx| {
                        app.set_remote_desktop_tools(tab_id, None, window, cx);
                    })),
                ),
            )
            .child(
                div()
                    .flex_shrink_0()
                    .text_sm()
                    .font_weight(FontWeight::SEMIBOLD)
                    .child(title),
            )
            .child(status_pill)
            .child(side_panel::scroll_body(
                ("rd-side-content", selected as usize),
                div()
                    .flex()
                    .flex_col()
                    .gap_2()
                    .children(action_note)
                    .child(content),
            ))
            .child(
                div()
                    .flex_shrink_0()
                    .flex()
                    .justify_end()
                    .gap_2()
                    .children(has_desktop.then_some(fs_btn))
                    .child(disc_btn),
            )
        })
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
                            .children(if is_connecting { None } else { self.render_remote_desktop_drive_tools(tab_idx, tab_id, is_vnc, cx) })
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
                            .children(self.render_remote_desktop_drive_tools(tab_idx, tab_id, is_vnc, cx))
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

        let tools = self.render_remote_desktop_tools(tab_idx, state, window, cx);
        div()
            .flex_1()
            .min_w_0()
            .min_h_0()
            .flex()
            .flex_col()
            .relative()
            .overflow_hidden()
            .bg(rgb(MacTheme::CONTENT_BG))
            .child(viewport)
            .children(tools)
    }
}
