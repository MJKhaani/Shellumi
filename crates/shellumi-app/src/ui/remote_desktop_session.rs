//! Remote desktop session rendering.
use super::*;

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

impl Shellumi {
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
        let proto_pill = div()
            .flex()
            .items_center()
            .gap_1p5()
            .px_2p5()
            .py_1()
            .rounded_md()
            .text_xs()
            .font_weight(FontWeight::SEMIBOLD)
            .bg(if is_vnc { rgb(0x3a1b5c) } else { rgb(0x103d3d) })
            .text_color(if is_vnc { rgb(0xbb86fc) } else { rgb(0x3de0d8) })
            .child(if is_vnc { "🖥️ VNC" } else { "🪟 RDP" });

        let (status_bg, status_color, status_text) = match state.status {
            RemoteDesktopStatus::Connected if has_desktop => {
                (rgb(0x0e3b2e), rgb(0x3dd68c), "● Connected".to_string())
            }
            RemoteDesktopStatus::Connected => (
                rgb(0x1a2e3b),
                rgb(MacTheme::ACCENT_BLUE),
                "Waiting for desktop…".to_string(),
            ),
            RemoteDesktopStatus::Connecting => (
                rgb(0x1a2e3b),
                rgb(MacTheme::ACCENT_BLUE),
                "◌ Connecting…".to_string(),
            ),
            RemoteDesktopStatus::Reconnecting {
                attempt,
                max_attempts,
            } => (
                rgb(0x3d2800),
                rgb(0xf2a900),
                format!("🔄 Reconnecting ({attempt}/{max_attempts})…"),
            ),
            RemoteDesktopStatus::NotConnected => {
                (rgb(0x282338), rgb(0xbb86fc), "○ Offline".to_string())
            }
            RemoteDesktopStatus::Disconnected => {
                (rgb(0x3e1717), rgb(0xeb5757), "○ Disconnected".to_string())
            }
            RemoteDesktopStatus::Error => (
                rgb(0x3e1717),
                rgb(MacTheme::DANGER),
                format!("⚠ Error: {}", state.error.as_deref().unwrap_or("Failed")),
            ),
        };

        let status_pill = div()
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

        let cad_btn = div()
            .id(("rd-cad", tab_idx))
            .px_2()
            .py_1()
            .rounded_sm()
            .bg(rgb(MacTheme::SURFACE_ACTIVE))
            .text_xs()
            .text_color(rgb(MacTheme::TEXT_PRIMARY))
            .cursor_pointer()
            .hover(|s| s.bg(rgb(MacTheme::SURFACE_HOVER)))
            .on_click(cx.listener(move |app, _, _, cx| {
                app.remote_desktop_send_shortcut(
                    tab_idx,
                    shellumi_remote_desktop::RemoteShortcut::CtrlAltDel,
                    cx,
                );
            }))
            .child(crate::ui::icon::Icon::new(crate::ui::icon::IconName::SendCtrlAltDel).size(14.0))
            .child("Ctrl+Alt+Del");

        let win_btn = div()
            .id(("rd-win", tab_idx))
            .flex()
            .items_center()
            .gap_1()
            .px_2()
            .py_1()
            .rounded_sm()
            .bg(rgb(MacTheme::SURFACE_ACTIVE))
            .text_xs()
            .text_color(rgb(MacTheme::TEXT_PRIMARY))
            .cursor_pointer()
            .hover(|s| s.bg(rgb(MacTheme::SURFACE_HOVER)))
            .on_click(cx.listener(move |app, _, _, cx| {
                app.remote_desktop_send_shortcut(
                    tab_idx,
                    shellumi_remote_desktop::RemoteShortcut::WinKey,
                    cx,
                );
            }))
            .child(crate::ui::icon::Icon::new(crate::ui::icon::IconName::SendWindowsKey).size(14.0))
            .child("Win");

        let alt_tab_btn = div()
            .id(("rd-alttab", tab_idx))
            .px_2()
            .py_1()
            .rounded_sm()
            .bg(rgb(MacTheme::SURFACE_ACTIVE))
            .text_xs()
            .text_color(rgb(MacTheme::TEXT_PRIMARY))
            .cursor_pointer()
            .hover(|s| s.bg(rgb(MacTheme::SURFACE_HOVER)))
            .on_click(cx.listener(move |app, _, _, cx| {
                app.remote_desktop_send_shortcut(
                    tab_idx,
                    shellumi_remote_desktop::RemoteShortcut::AltTab,
                    cx,
                );
            }))
            .child("Alt+Tab");

        let clip_btn = div()
            .id(("rd-clip", tab_idx))
            .flex()
            .items_center()
            .gap_1()
            .px_2()
            .py_1()
            .rounded_sm()
            .bg(rgb(MacTheme::SURFACE_ACTIVE))
            .text_xs()
            .text_color(rgb(MacTheme::TEXT_PRIMARY))
            .cursor_pointer()
            .hover(|s| s.bg(rgb(MacTheme::SURFACE_HOVER)))
            .on_click(cx.listener(move |app, _, _, cx| {
                app.remote_desktop_sync_clipboard(tab_idx, cx);
            }))
            .child(
                crate::ui::icon::Icon::new(crate::ui::icon::IconName::RemoteClipboard).size(14.0),
            )
            .child("Sync Clipboard");

        let send_files_btn = div()
            .id(("rd-send-files", tab_idx))
            .flex()
            .items_center()
            .gap_1()
            .px_2()
            .py_1()
            .rounded_sm()
            .bg(rgb(MacTheme::SURFACE_ACTIVE))
            .text_xs()
            .text_color(rgb(MacTheme::TEXT_PRIMARY))
            .cursor_pointer()
            .hover(|s| s.bg(rgb(MacTheme::SURFACE_HOVER)))
            .on_click(cx.listener(move |app, _, _, cx| {
                app.remote_desktop_choose_and_send_files(tab_idx, cx);
            }))
            .child(crate::ui::icon::Icon::new(crate::ui::icon::IconName::SharedDrive).size(14.0))
            .child("Send Files…");

        let (audio_icon, audio_label, audio_color) = if !state.enable_audio {
            ("🔇", "Audio Off", rgb(MacTheme::TEXT_TERTIARY))
        } else if state.audio_muted {
            ("🔇", "Muted", rgb(0xeb5757))
        } else if state.audio_active {
            ("🔊", "Audio (active)", rgb(0x3dd68c))
        } else {
            ("🔊", "Audio", rgb(MacTheme::TEXT_PRIMARY))
        };

        let mute_btn = div()
            .id(("rd-audio-mute", tab_idx))
            .flex()
            .items_center()
            .gap_1()
            .px_2()
            .py_1()
            .rounded_sm()
            .bg(rgb(MacTheme::SURFACE_ACTIVE))
            .text_xs()
            .text_color(audio_color)
            .cursor_pointer()
            .hover(|s| s.bg(rgb(MacTheme::SURFACE_HOVER)))
            .on_click(cx.listener(move |app, _, _, cx| {
                app.remote_desktop_toggle_mute(tab_idx, cx);
            }))
            .child(format!("{audio_icon} {audio_label}"));

        let vol_down_btn = div()
            .id(("rd-vol-down", tab_idx))
            .px_1p5()
            .py_1()
            .rounded_l_sm()
            .bg(rgb(MacTheme::SURFACE_ACTIVE))
            .text_xs()
            .text_color(rgb(MacTheme::TEXT_PRIMARY))
            .cursor_pointer()
            .hover(|s| s.bg(rgb(MacTheme::SURFACE_HOVER)))
            .on_click(cx.listener(move |app, _, _, cx| {
                let current = app
                    .tabs
                    .get(tab_idx)
                    .and_then(|t| t.remote_desktop_state.as_ref())
                    .map(|s| s.audio_volume)
                    .unwrap_or(100);
                app.remote_desktop_set_volume(tab_idx, current.saturating_sub(10), cx);
            }))
            .child("🔉 -");

        let vol_label = div()
            .px_1p5()
            .py_1()
            .bg(rgb(MacTheme::SURFACE))
            .text_xs()
            .text_color(rgb(MacTheme::TEXT_PRIMARY))
            .child(format!("{}%", state.audio_volume));

        let vol_up_btn = div()
            .id(("rd-vol-up", tab_idx))
            .px_1p5()
            .py_1()
            .rounded_r_sm()
            .bg(rgb(MacTheme::SURFACE_ACTIVE))
            .text_xs()
            .text_color(rgb(MacTheme::TEXT_PRIMARY))
            .cursor_pointer()
            .hover(|s| s.bg(rgb(MacTheme::SURFACE_HOVER)))
            .on_click(cx.listener(move |app, _, _, cx| {
                let current = app
                    .tabs
                    .get(tab_idx)
                    .and_then(|t| t.remote_desktop_state.as_ref())
                    .map(|s| s.audio_volume)
                    .unwrap_or(100);
                app.remote_desktop_set_volume(tab_idx, (current + 10).min(100), cx);
            }))
            .child("+ 🔊");

        let volume_ctrl = div()
            .flex()
            .items_center()
            .child(vol_down_btn)
            .child(vol_label)
            .child(vol_up_btn);

        let (mic_icon, mic_label, mic_color) = if !state.enable_microphone {
            ("🎙️", "Mic Off", rgb(MacTheme::TEXT_TERTIARY))
        } else if state.mic_muted {
            ("🎙️❌", "Mic Muted", rgb(0xeb5757))
        } else if state.mic_active {
            ("🎙️", "Mic (active)", rgb(0x3dd68c))
        } else {
            ("🎙️", "Mic", rgb(MacTheme::TEXT_PRIMARY))
        };

        let mic_mute_btn = if state.protocol == RemoteDesktopProtocol::Rdp {
            Some(
                div()
                    .id(("rd-mic-mute", tab_idx))
                    .flex()
                    .items_center()
                    .gap_1()
                    .px_2()
                    .py_1()
                    .rounded_sm()
                    .bg(rgb(MacTheme::SURFACE_ACTIVE))
                    .text_xs()
                    .text_color(mic_color)
                    .cursor_pointer()
                    .hover(|s| s.bg(rgb(MacTheme::SURFACE_HOVER)))
                    .on_click(cx.listener(move |app, _, _, cx| {
                        app.remote_desktop_toggle_mic_mute(tab_idx, cx);
                    }))
                    .child(format!("{mic_icon} {mic_label}")),
            )
        } else {
            None
        };

        let mic_volume_ctrl =
            if state.protocol == RemoteDesktopProtocol::Rdp && state.enable_microphone {
                let mic_down_btn = div()
                    .id(("rd-mic-down", tab_idx))
                    .px_1p5()
                    .py_1()
                    .rounded_l_sm()
                    .bg(rgb(MacTheme::SURFACE_ACTIVE))
                    .text_xs()
                    .text_color(rgb(MacTheme::TEXT_PRIMARY))
                    .cursor_pointer()
                    .hover(|s| s.bg(rgb(MacTheme::SURFACE_HOVER)))
                    .on_click(cx.listener(move |app, _, _, cx| {
                        let current = app
                            .tabs
                            .get(tab_idx)
                            .and_then(|t| t.remote_desktop_state.as_ref())
                            .map(|s| s.mic_volume)
                            .unwrap_or(100);
                        app.remote_desktop_set_mic_volume(tab_idx, current.saturating_sub(10), cx);
                    }))
                    .child("🎙️ -");

                let mic_vol_label = div()
                    .px_1p5()
                    .py_1()
                    .bg(rgb(MacTheme::SURFACE))
                    .text_xs()
                    .text_color(rgb(MacTheme::TEXT_PRIMARY))
                    .child(format!("{}%", state.mic_volume));

                let mic_up_btn = div()
                    .id(("rd-mic-up", tab_idx))
                    .px_1p5()
                    .py_1()
                    .rounded_r_sm()
                    .bg(rgb(MacTheme::SURFACE_ACTIVE))
                    .text_xs()
                    .text_color(rgb(MacTheme::TEXT_PRIMARY))
                    .cursor_pointer()
                    .hover(|s| s.bg(rgb(MacTheme::SURFACE_HOVER)))
                    .on_click(cx.listener(move |app, _, _, cx| {
                        let current = app
                            .tabs
                            .get(tab_idx)
                            .and_then(|t| t.remote_desktop_state.as_ref())
                            .map(|s| s.mic_volume)
                            .unwrap_or(100);
                        app.remote_desktop_set_mic_volume(tab_idx, (current + 10).min(200), cx);
                    }))
                    .child("+ 🎙️");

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

        let scale_fit = div()
            .id(("rd-scale-fit", tab_idx))
            .px_2()
            .py_1()
            .rounded_l_sm()
            .text_xs()
            .cursor_pointer()
            .bg(if state.scale_mode == RemoteDesktopScaleMode::Fit {
                rgb(MacTheme::ACCENT_BLUE)
            } else {
                rgb(MacTheme::SURFACE)
            })
            .text_color(if state.scale_mode == RemoteDesktopScaleMode::Fit {
                rgb(0xffffff)
            } else {
                rgb(MacTheme::TEXT_SECONDARY)
            })
            .on_click(cx.listener(move |app, _, _, cx| {
                app.remote_desktop_set_scale_mode(tab_idx, RemoteDesktopScaleMode::Fit, cx);
            }))
            .child("Fit");

        let scale_orig = div()
            .id(("rd-scale-orig", tab_idx))
            .px_2()
            .py_1()
            .text_xs()
            .cursor_pointer()
            .bg(if state.scale_mode == RemoteDesktopScaleMode::Original {
                rgb(MacTheme::ACCENT_BLUE)
            } else {
                rgb(MacTheme::SURFACE)
            })
            .text_color(if state.scale_mode == RemoteDesktopScaleMode::Original {
                rgb(0xffffff)
            } else {
                rgb(MacTheme::TEXT_SECONDARY)
            })
            .on_click(cx.listener(move |app, _, _, cx| {
                app.remote_desktop_set_scale_mode(tab_idx, RemoteDesktopScaleMode::Original, cx);
            }))
            .child("Actual Size");

        let scale_fill = div()
            .id(("rd-scale-fill", tab_idx))
            .px_2()
            .py_1()
            .rounded_r_sm()
            .text_xs()
            .cursor_pointer()
            .bg(if state.scale_mode == RemoteDesktopScaleMode::Fill {
                rgb(MacTheme::ACCENT_BLUE)
            } else {
                rgb(MacTheme::SURFACE)
            })
            .text_color(if state.scale_mode == RemoteDesktopScaleMode::Fill {
                rgb(0xffffff)
            } else {
                rgb(MacTheme::TEXT_SECONDARY)
            })
            .on_click(cx.listener(move |app, _, _, cx| {
                app.remote_desktop_set_scale_mode(tab_idx, RemoteDesktopScaleMode::Fill, cx);
            }))
            .child("Fill (Stretch)");

        let res_1080p = div()
            .id(("rd-res-1080p", tab_idx))
            .px_2()
            .py_1()
            .rounded_l_sm()
            .text_xs()
            .cursor_pointer()
            .bg(if state.width == 1920 && state.height == 1080 {
                rgb(MacTheme::ACCENT_BLUE)
            } else {
                rgb(MacTheme::SURFACE)
            })
            .text_color(if state.width == 1920 && state.height == 1080 {
                rgb(0xffffff)
            } else {
                rgb(MacTheme::TEXT_SECONDARY)
            })
            .hover(|s| s.bg(rgb(MacTheme::SURFACE_HOVER)))
            .on_click(cx.listener(move |app, _, _, cx| {
                app.remote_desktop_request_resize(tab_idx, 1920, 1080, cx);
            }))
            .child("1080p");

        let res_1440p = div()
            .id(("rd-res-1440p", tab_idx))
            .px_2()
            .py_1()
            .text_xs()
            .cursor_pointer()
            .bg(if state.width == 2560 && state.height == 1440 {
                rgb(MacTheme::ACCENT_BLUE)
            } else {
                rgb(MacTheme::SURFACE)
            })
            .text_color(if state.width == 2560 && state.height == 1440 {
                rgb(0xffffff)
            } else {
                rgb(MacTheme::TEXT_SECONDARY)
            })
            .hover(|s| s.bg(rgb(MacTheme::SURFACE_HOVER)))
            .on_click(cx.listener(move |app, _, _, cx| {
                app.remote_desktop_request_resize(tab_idx, 2560, 1440, cx);
            }))
            .child("1440p");

        let res_4k = div()
            .id(("rd-res-4k", tab_idx))
            .px_2()
            .py_1()
            .rounded_r_sm()
            .text_xs()
            .cursor_pointer()
            .bg(if state.width == 3840 && state.height == 2160 {
                rgb(MacTheme::ACCENT_BLUE)
            } else {
                rgb(MacTheme::SURFACE)
            })
            .text_color(if state.width == 3840 && state.height == 2160 {
                rgb(0xffffff)
            } else {
                rgb(MacTheme::TEXT_SECONDARY)
            })
            .hover(|s| s.bg(rgb(MacTheme::SURFACE_HOVER)))
            .on_click(cx.listener(move |app, _, _, cx| {
                app.remote_desktop_request_resize(tab_idx, 3840, 2160, cx);
            }))
            .child("4K");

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

        let res_match_viewport = div()
            .id(("rd-res-viewport", tab_id))
            .px_2()
            .py_1()
            .rounded_sm()
            .text_xs()
            .bg(rgb(MacTheme::SURFACE_ACTIVE))
            .text_color(if has_measured_viewport {
                rgb(MacTheme::TEXT_PRIMARY)
            } else {
                rgb(MacTheme::TEXT_TERTIARY)
            })
            .cursor(if has_measured_viewport {
                gpui::CursorStyle::PointingHand
            } else {
                gpui::CursorStyle::Arrow
            })
            .hover(|s| {
                if has_measured_viewport {
                    s.bg(rgb(MacTheme::SURFACE_HOVER))
                } else {
                    s
                }
            })
            .on_click(cx.listener(move |app, _, _window, cx| {
                app.remote_desktop_match_viewport(tab_id, cx);
            }))
            .child(crate::ui::icon::Icon::new(crate::ui::icon::IconName::DynamicResize).size(14.0))
            .child(if has_measured_viewport {
                "Match Viewport"
            } else {
                "Waiting for layout…"
            });

        let res_auto_toggle = div()
            .id(("rd-auto-resize-toggle", tab_id))
            .px_2()
            .py_1()
            .rounded_sm()
            .text_xs()
            .bg(if dynamic_resize_enabled {
                rgb(MacTheme::ACCENT_BLUE)
            } else {
                rgb(MacTheme::SURFACE_ACTIVE)
            })
            .text_color(if dynamic_resize_enabled {
                rgb(0xffffff)
            } else {
                rgb(MacTheme::TEXT_SECONDARY)
            })
            .cursor_pointer()
            .hover(|s| s.opacity(0.9))
            .on_click(cx.listener(move |app, _, _window, cx| {
                app.remote_desktop_toggle_dynamic_resize(tab_id, cx);
            }))
            .child(if !display_control_ready {
                if dynamic_resize_enabled {
                    "Auto-Resize: On (waiting caps)"
                } else {
                    "Auto-Resize: Off"
                }
            } else if dynamic_resize_enabled {
                "Auto-Resize: On"
            } else {
                "Auto-Resize: Off"
            });

        let res_indicator = if state.display_control_ready {
            div()
                .flex()
                .items_center()
                .gap_1()
                .px_2()
                .py_1()
                .rounded_sm()
                .bg(rgb(0x103d3d))
                .text_xs()
                .text_color(rgb(0x3de0d8))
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

        let drive_btn = if state.protocol == RemoteDesktopProtocol::Rdp {
            let drive_label = if let Some(name) = &state.drive_name {
                if state.drive_mounted {
                    format!("📁 Drive: {name} (Mounted)")
                } else {
                    format!("📁 Drive: {name}")
                }
            } else if state.drive_mounted {
                "📁 Drive: Mounted".to_string()
            } else {
                "📁 Shared Drive".to_string()
            };

            Some(
                div()
                    .id(("rd-shared-drive", tab_idx))
                    .px_2()
                    .py_1()
                    .rounded_sm()
                    .text_xs()
                    .cursor_pointer()
                    .bg(if state.drive_mounted {
                        rgb(0x133826)
                    } else {
                        rgb(MacTheme::SURFACE)
                    })
                    .text_color(if state.drive_mounted {
                        rgb(0x34d399)
                    } else {
                        rgb(MacTheme::TEXT_SECONDARY)
                    })
                    .hover(|s| s.bg(rgb(MacTheme::SURFACE_HOVER)))
                    .on_click(cx.listener(move |app, _, _, cx| {
                        let default_dir = shellumi_rdp::default_shared_folder();
                        app.remote_desktop_choose_shared_folder(tab_idx, default_dir, cx);
                    }))
                    .child(drive_label),
            )
        } else {
            None
        };

        let view_only_btn = div()
            .id(("rd-viewonly", tab_idx))
            .px_2()
            .py_1()
            .rounded_sm()
            .text_xs()
            .cursor_pointer()
            .bg(if state.view_only {
                rgb(0x4a3200)
            } else {
                rgb(MacTheme::SURFACE)
            })
            .text_color(if state.view_only {
                rgb(0xf5a623)
            } else {
                rgb(MacTheme::TEXT_SECONDARY)
            })
            .on_click(cx.listener(move |app, _, _, cx| {
                app.remote_desktop_toggle_view_only(tab_idx, cx);
            }))
            .child(if state.view_only {
                "👁️ View Only"
            } else {
                "🖱️ Interactive"
            });

        let is_fs = window.is_fullscreen();
        let fs_btn = div()
            .id(("rd-fullscreen", tab_idx))
            .px_2()
            .py_1()
            .rounded_sm()
            .bg(if is_fs {
                rgb(MacTheme::ACCENT_BLUE)
            } else {
                rgb(MacTheme::SURFACE_ACTIVE)
            })
            .text_xs()
            .text_color(if is_fs {
                rgb(0xffffff)
            } else {
                rgb(MacTheme::TEXT_PRIMARY)
            })
            .cursor_pointer()
            .hover(|s| s.bg(rgb(MacTheme::SURFACE_HOVER)))
            .on_click(cx.listener(move |app, _, window, cx| {
                window.toggle_fullscreen();
                app.invalidate_layout();
                cx.notify();
            }))
            .child(if is_fs {
                "⤓ Exit Fullscreen"
            } else {
                "⛶ Fullscreen"
            });

        let diag_btn = div()
            .id(("rd-diagnostics", tab_idx))
            .px_2()
            .py_1()
            .rounded_sm()
            .bg(if self.inspector_coordinator.is_open() {
                rgb(MacTheme::ACCENT_BLUE)
            } else {
                rgb(MacTheme::SURFACE_ACTIVE)
            })
            .text_xs()
            .text_color(if self.inspector_coordinator.is_open() {
                rgb(0xffffff)
            } else {
                rgb(MacTheme::TEXT_PRIMARY)
            })
            .cursor_pointer()
            .hover(|s| s.bg(rgb(MacTheme::SURFACE_HOVER)))
            .on_click(cx.listener(move |app, _, _, cx| {
                app.toggle_session_inspector(tab_idx, cx);
            }))
            .child(
                crate::ui::icon::Icon::new(crate::ui::icon::IconName::SessionTelemetry)
                    .size(14.0)
                    .active(self.inspector_coordinator.is_open()),
            )
            .child("Telemetry");

        let is_reconnecting = matches!(state.status, RemoteDesktopStatus::Reconnecting { .. });
        let disc_btn =
            if is_connected || state.status == RemoteDesktopStatus::Connecting || is_reconnecting {
                div()
                    .id(("rd-disconnect", tab_idx))
                    .px_2p5()
                    .py_1()
                    .rounded_sm()
                    .text_xs()
                    .bg(rgb(0x3e1717))
                    .text_color(rgb(MacTheme::DANGER))
                    .cursor_pointer()
                    .hover(|s| s.bg(rgb(MacTheme::DANGER)).text_color(rgb(0xffffff)))
                    .on_click(cx.listener(move |app, _, _, cx| {
                        if let Some(idx) = app.tabs.iter().position(|tab| tab.id == tab_id) {
                            app.remote_desktop_disconnect(idx, cx);
                        }
                    }))
                    .child(if is_reconnecting {
                        "⏹ Cancel Reconnect"
                    } else if state.status == RemoteDesktopStatus::Connecting {
                        "Cancel"
                    } else {
                        "Disconnect"
                    })
            } else {
                div()
                    .id(("rd-reconnect", tab_idx))
                    .px_2p5()
                    .py_1()
                    .rounded_sm()
                    .text_xs()
                    .bg(rgb(MacTheme::ACCENT_BLUE))
                    .text_color(rgb(0xffffff))
                    .cursor_pointer()
                    .on_click(cx.listener(move |app, _, window, cx| {
                        if let Some(idx) = app.tabs.iter().position(|tab| tab.id == tab_id) {
                            app.remote_desktop_reconnect(idx, window, cx);
                        }
                    }))
                    .child(if state.status == RemoteDesktopStatus::NotConnected {
                        "▶ Connect"
                    } else {
                        "🔄 Reconnect"
                    })
            };

        let action_note = state.last_action_note.as_ref().map(|note| {
            div()
                .px_2()
                .py_0p5()
                .rounded_sm()
                .bg(rgb(MacTheme::SURFACE_ACTIVE))
                .text_xs()
                .text_color(rgb(MacTheme::ACCENT_BLUE))
                .child(note.clone())
        });

        // Dropdown triggers
        let display_menu_btn = div()
            .id(("rd-menu-display-btn", tab_idx))
            .flex()
            .items_center()
            .gap_1()
            .px_2()
            .py_1()
            .rounded_sm()
            .bg(if self.rd_display_menu_open {
                rgb(MacTheme::ACCENT_BLUE)
            } else {
                rgb(MacTheme::SURFACE_ACTIVE)
            })
            .text_xs()
            .text_color(if self.rd_display_menu_open {
                rgb(0xffffff)
            } else {
                rgb(MacTheme::TEXT_PRIMARY)
            })
            .cursor_pointer()
            .hover(|s| s.bg(rgb(MacTheme::SURFACE_HOVER)))
            .on_click(cx.listener(move |app, _, _, cx| {
                app.rd_display_menu_open = !app.rd_display_menu_open;
                app.rd_keyboard_menu_open = false;
                app.rd_more_menu_open = false;
                cx.notify();
            }))
            .child(
                crate::ui::icon::Icon::new(crate::ui::icon::IconName::DisplayResolution)
                    .size(14.0)
                    .active(self.rd_display_menu_open),
            )
            .child("Display ▾");

        let keyboard_menu_btn = div()
            .id(("rd-menu-keyboard-btn", tab_idx))
            .flex()
            .items_center()
            .gap_1()
            .px_2()
            .py_1()
            .rounded_sm()
            .bg(if self.rd_keyboard_menu_open {
                rgb(MacTheme::ACCENT_BLUE)
            } else {
                rgb(MacTheme::SURFACE_ACTIVE)
            })
            .text_xs()
            .text_color(if self.rd_keyboard_menu_open {
                rgb(0xffffff)
            } else {
                rgb(MacTheme::TEXT_PRIMARY)
            })
            .cursor_pointer()
            .hover(|s| s.bg(rgb(MacTheme::SURFACE_HOVER)))
            .on_click(cx.listener(move |app, _, _, cx| {
                app.rd_keyboard_menu_open = !app.rd_keyboard_menu_open;
                app.rd_display_menu_open = false;
                app.rd_more_menu_open = false;
                cx.notify();
            }))
            .child(
                crate::ui::icon::Icon::new(crate::ui::icon::IconName::RemoteKeyboard)
                    .size(14.0)
                    .active(self.rd_keyboard_menu_open),
            )
            .child("Keyboard ▾");

        let more_menu_btn = div()
            .id(("rd-menu-more-btn", tab_idx))
            .flex()
            .items_center()
            .gap_1()
            .px_2()
            .py_1()
            .rounded_sm()
            .bg(if self.rd_more_menu_open {
                rgb(MacTheme::ACCENT_BLUE)
            } else {
                rgb(MacTheme::SURFACE_ACTIVE)
            })
            .text_xs()
            .text_color(if self.rd_more_menu_open {
                rgb(0xffffff)
            } else {
                rgb(MacTheme::TEXT_PRIMARY)
            })
            .cursor_pointer()
            .hover(|s| s.bg(rgb(MacTheme::SURFACE_HOVER)))
            .on_click(cx.listener(move |app, _, _, cx| {
                app.rd_more_menu_open = !app.rd_more_menu_open;
                app.rd_display_menu_open = false;
                app.rd_keyboard_menu_open = false;
                cx.notify();
            }))
            .child(
                crate::ui::icon::Icon::new(crate::ui::icon::IconName::More)
                    .size(14.0)
                    .active(self.rd_more_menu_open),
            )
            .child("More ▾");

        let display_menu_popover = if self.rd_display_menu_open && has_desktop {
            Some(
                div()
                    .id(("rd-display-popover-backdrop", tab_idx))
                    .absolute()
                    .inset_0()
                    .on_click(cx.listener(|app, _, _, cx| {
                        app.rd_display_menu_open = false;
                        cx.notify();
                    }))
                    .child(
                        div()
                            .id(("rd-display-popover", tab_idx))
                            .absolute()
                            .top(px(4.0))
                            .right(px(8.0))
                            .w_full()
                            .max_w(px(280.0))
                            .rounded_lg()
                            .bg(rgb(0x181a24))
                            .border_1()
                            .border_color(rgb(0x2d3245))
                            .p_3()
                            .shadow_2xl()
                            .flex()
                            .flex_col()
                            .gap_2p5()
                            .on_click(cx.listener(|_, _, _, cx| {
                                cx.stop_propagation();
                            }))
                            .child(
                                div()
                                    .text_xs()
                                    .font_weight(FontWeight::BOLD)
                                    .text_color(rgb(MacTheme::TEXT_SECONDARY))
                                    .child("SCALING MODE"),
                            )
                            .child(
                                div()
                                    .flex()
                                    .items_center()
                                    .child(scale_fit)
                                    .child(scale_orig)
                                    .child(scale_fill),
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
                                                .child(div().flex().items_center()
                                                    .child(res_1080p)
                                                    .child(res_1440p)
                                                    .child(res_4k))
                                                .child(res_match_viewport)
                                                .child(res_auto_toggle)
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
                                        .children(self.rd_resize_state.get(&tab_id).and_then(|resize| {
                                            resize.in_flight.map(|request| format!("Requesting {} × {}…", request.dimensions.0, request.dimensions.1))
                                                .or_else(|| resize.last_error.clone())
                                        }).map(|message| div().text_xs().child(message))),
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
                            .child(view_only_btn),
                    ),
            )
        } else {
            None
        };

        let keyboard_menu_popover = if self.rd_keyboard_menu_open && has_desktop {
            Some(
                div()
                    .id(("rd-keyboard-popover-backdrop", tab_idx))
                    .absolute()
                    .inset_0()
                    .on_click(cx.listener(|app, _, _, cx| {
                        app.rd_keyboard_menu_open = false;
                        cx.notify();
                    }))
                    .child(
                        div()
                            .id(("rd-keyboard-popover", tab_idx))
                            .absolute()
                            .top(px(4.0))
                            .right(px(240.0))
                            .w(px(220.0))
                            .rounded_lg()
                            .bg(rgb(0x181a24))
                            .border_1()
                            .border_color(rgb(0x2d3245))
                            .p_3()
                            .shadow_2xl()
                            .flex()
                            .flex_col()
                            .gap_2()
                            .on_click(cx.listener(|_, _, _, cx| {
                                cx.stop_propagation();
                            }))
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
                    ),
            )
        } else {
            None
        };

        let more_menu_popover = if self.rd_more_menu_open && has_desktop {
            Some(
                div()
                    .id(("rd-more-popover-backdrop", tab_idx))
                    .absolute()
                    .inset_0()
                    .on_click(cx.listener(|app, _, _, cx| {
                        app.rd_more_menu_open = false;
                        cx.notify();
                    }))
                    .child(
                        div()
                            .id(("rd-more-popover", tab_idx))
                            .absolute()
                            .top(px(4.0))
                            .right(px(160.0))
                            .w(px(260.0))
                            .rounded_lg()
                            .bg(rgb(0x181a24))
                            .border_1()
                            .border_color(rgb(0x2d3245))
                            .p_3()
                            .shadow_2xl()
                            .flex()
                            .flex_col()
                            .gap_2p5()
                            .on_click(cx.listener(|_, _, _, cx| {
                                cx.stop_propagation();
                            }))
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
                                        .child(send_files_btn)
                                        .children(drive_btn)
                                        .child(div().h(px(1.0)).bg(rgb(MacTheme::SEPARATOR)))
                                        .child(
                                            div()
                                                .text_xs()
                                                .font_weight(FontWeight::BOLD)
                                                .text_color(rgb(MacTheme::TEXT_SECONDARY))
                                                .child("AUDIO OUTPUT"),
                                        )
                                        .child(
                                            div()
                                                .flex()
                                                .items_center()
                                                .gap_2()
                                                .child(mute_btn)
                                                .child(volume_ctrl),
                                        ),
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
                    ),
            )
        } else {
            None
        };

        let toolbar = div()
            .h(px(36.0))
            .px_3()
            .flex()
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
                    .child(proto_pill)
                    .child(
                        div()
                            .text_xs()
                            .font_weight(FontWeight::SEMIBOLD)
                            .text_color(rgb(MacTheme::TEXT_PRIMARY))
                            .child(state.target.clone()),
                    )
                    .child(status_pill)
                    .children(has_desktop.then_some(action_note).flatten()),
            )
            .child(
                div()
                    .flex()
                    .items_center()
                    .gap_1p5()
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
                                if is_vnc {
                                    "Not Supported (VNC Protocol)"
                                } else if state.drive_mounted {
                                    "Mounted (\\tsclient)"
                                } else if state.shared_folder.is_some() {
                                    "Announced (Awaiting Server Mount)"
                                } else {
                                    "Ready (Default / On Demand)"
                                },
                            ))
                            .child(spec_row(
                                "Redirected Folder",
                                &state
                                    .shared_folder
                                    .as_ref()
                                    .map(|p| p.to_string_lossy().to_string())
                                    .unwrap_or_else(|| "Not mounted".into()),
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
            RemoteDesktopStatus::Reconnecting { .. } if state.render_image.is_some() => self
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
                        rgb(0x1a2e3b),
                        rgb(MacTheme::ACCENT_BLUE),
                        "◌ Connecting…".to_string(),
                    ),
                    RemoteDesktopStatus::Reconnecting {
                        attempt,
                        max_attempts,
                    } => (
                        rgb(0x3d2800),
                        rgb(0xf2a900),
                        format!("🔄 Reconnecting ({attempt}/{max_attempts})…"),
                    ),
                    _ => (rgb(0x282338), rgb(0xbb86fc), "○ Not Connected".to_string()),
                };
                div()
                    .flex_1()
                    .min_h_0()
                    .id(("rd-connection-scroll", tab_id))
                    .overflow_y_scroll()
                    .flex()
                    .flex_col()
                    .items_center()
                    .p_3()
                    .bg(rgb(0x0c0f14))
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
                                    .child(
                                        div()
                                            .flex()
                                            .items_center()
                                            .gap_3()
                                            .child(div().text_2xl().child(if is_vnc { "🖥️" } else { "🪟" }))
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
                                    .bg(rgb(MacTheme::SURFACE_ACTIVE))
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
                            .child(
                                div()
                                    .flex()
                                    .items_center()
                                    .justify_end()
                                    .gap_2()
                                    .mt_2()
                                    .child(
                                        div()
                                            .id(("rd-connect-center", tab_idx))
                                            .tab_index(0)
                                            .px_4()
                                            .py_2()
                                            .rounded_md()
                                            .bg(rgb(MacTheme::ACCENT_BLUE))
                                            .text_xs()
                                            .font_weight(FontWeight::SEMIBOLD)
                                            .text_color(rgb(0xffffff))
                                            .cursor_pointer()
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
                    .bg(rgb(0x0c0f14))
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
                                if !is_vnc && (err.contains("authentication rejected") || err.contains("CredSSP")) {
                                    Some(
                                        div()
                                            .w_full()
                                            .p_2p5()
                                            .rounded_md()
                                            .bg(rgb(0x1e1b2e))
                                            .border_1()
                                            .border_color(rgb(0x352e4d))
                                            .flex()
                                            .flex_col()
                                            .gap_1()
                                            .child(
                                                div()
                                                    .text_xs()
                                                    .font_weight(FontWeight::SEMIBOLD)
                                                    .text_color(rgb(0xbb86fc))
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
                                            .bg(rgb(0x1e1b2e))
                                            .border_1()
                                            .border_color(rgb(0x352e4d))
                                            .flex()
                                            .flex_col()
                                            .gap_1()
                                            .child(
                                                div()
                                                    .text_xs()
                                                    .font_weight(FontWeight::SEMIBOLD)
                                                    .text_color(rgb(0xbb86fc))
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
                            .child(
                                div()
                                    .flex()
                                    .items_center()
                                    .gap_2()
                                    .mt_2()
                                    .child(
                                        div()
                                            .id(("rd-reconnect-center", tab_idx))
                                            .tab_index(0)
                                            .px_4()
                                            .py_2()
                                            .rounded_md()
                                            .bg(rgb(MacTheme::ACCENT_BLUE))
                                            .text_xs()
                                            .font_weight(FontWeight::SEMIBOLD)
                                            .text_color(rgb(0xffffff))
                                            .cursor_pointer()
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
                                        div()
                                            .id(("rd-edit-creds-center", tab_idx))
                                            .tab_index(0)
                                            .px_4()
                                            .py_2()
                                            .rounded_md()
                                            .bg(rgb(MacTheme::SURFACE_ACTIVE))
                                            .border_1()
                                            .border_color(rgb(MacTheme::BORDER))
                                            .text_xs()
                                            .font_weight(FontWeight::SEMIBOLD)
                                            .text_color(rgb(MacTheme::TEXT_PRIMARY))
                                            .cursor_pointer()
                                            .hover(|s| s.bg(rgb(MacTheme::SURFACE_HOVER)))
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
                    crate::RdTransferPhase::Completed => ("Completed", rgb(0x3dd68c)),
                    crate::RdTransferPhase::Failed => ("Failed", rgb(0xeb5757)),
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
            .child(toolbar)
            .child(content_container)
            .children(transfer_inspector)
    }
}
