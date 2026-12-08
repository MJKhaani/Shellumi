//! Playback controls and terminal canvas for the Session Logs page.
use super::*;

impl Shellumi {
    pub(crate) fn render_recording_player(
        &self,
        modal: &SessionReplayModalState,
        cx: &mut Context<Self>,
    ) -> gpui::Div {
        let mut player_body = div().flex().flex_col().gap_3();

        if let Some(ref cur) = modal.current_recording {
            let engine_opt = modal.playback_engine.as_ref();
            let status_badge = if let Some(e) = engine_opt {
                match e.status() {
                    PlaybackStatus::Playing => div()
                        .bg(rgb(MacTheme::SUCCESS))
                        .text_color(rgb(0xffffff))
                        .child("▶ PLAYING"),
                    PlaybackStatus::Paused => div()
                        .bg(rgb(MacTheme::WARNING))
                        .text_color(rgb(0x000000))
                        .child("⏸ PAUSED"),
                    PlaybackStatus::Completed => div()
                        .bg(rgb(MacTheme::ACCENT_BLUE))
                        .text_color(rgb(0xffffff))
                        .child("✓ COMPLETED"),
                    PlaybackStatus::Stopped => div()
                        .bg(rgb(MacTheme::SURFACE_HOVER))
                        .text_color(rgb(MacTheme::TEXT_SECONDARY))
                        .child("⏹ STOPPED"),
                }
            } else {
                div()
                    .bg(rgb(MacTheme::SURFACE_HOVER))
                    .text_color(rgb(MacTheme::TEXT_SECONDARY))
                    .child("⏹ STOPPED")
            };

            // Player Header Strip
            let p_header = div()
                .flex()
                .items_center()
                .justify_between()
                .child(
                    div()
                        .flex()
                        .flex_col()
                        .child(
                            div()
                                .text_sm()
                                .font_weight(FontWeight::BOLD)
                                .text_color(rgb(MacTheme::TEXT_PRIMARY))
                                .child(cur.title.clone()),
                        )
                        .child(
                            div()
                                .text_xs()
                                .text_color(rgb(MacTheme::TEXT_TERTIARY))
                                .child(format!(
                                    "Duration: {} • {} events • Recorded at {}",
                                    format_duration_hms(cur.duration_secs),
                                    cur.event_count,
                                    cur.recorded_at
                                )),
                        ),
                )
                .child(
                    div()
                        .px_2p5()
                        .py_1()
                        .rounded_sm()
                        .text_xs()
                        .font_weight(FontWeight::BOLD)
                        .child(status_badge),
                );
            player_body = player_body.child(p_header);

            // Scrubber and Controls Bar
            let (time_label, speed_label, is_playing) = if let Some(e) = engine_opt {
                (
                    e.formatted_time(),
                    e.speed().display_label(),
                    e.status() == PlaybackStatus::Playing,
                )
            } else {
                ("00:00 / 00:00".to_string(), "1.0x", false)
            };

            let mut controls_bar = div()
                .p_3()
                .rounded_lg()
                .bg(rgb(MacTheme::INPUT_BG))
                .border_1()
                .border_color(rgb(MacTheme::SEPARATOR))
                .flex()
                .items_center()
                .justify_between();

            let playback_btns = div()
                .flex()
                .items_center()
                .gap_2()
                .child(
                    div()
                        .id("player-toggle-btn")
                        .px_3()
                        .py_1p5()
                        .rounded_sm()
                        .bg(if is_playing {
                            rgb(MacTheme::WARNING)
                        } else {
                            rgb(MacTheme::SUCCESS)
                        })
                        .text_xs()
                        .font_weight(FontWeight::BOLD)
                        .text_color(if is_playing {
                            rgb(0x000000)
                        } else {
                            rgb(0xffffff)
                        })
                        .cursor_pointer()
                        .on_click(cx.listener(|app, _, _, cx| {
                            app.toggle_modal_playback(cx);
                        }))
                        .child(if is_playing { "⏸ Pause" } else { "▶ Play" }),
                )
                .child(
                    div()
                        .id("player-back-5s-btn")
                        .px_2p5()
                        .py_1p5()
                        .rounded_sm()
                        .bg(rgb(MacTheme::SURFACE_HOVER))
                        .text_xs()
                        .text_color(rgb(MacTheme::TEXT_PRIMARY))
                        .cursor_pointer()
                        .on_click(cx.listener(|app, _, _, cx| {
                            app.step_modal_playback(-5.0, cx);
                        }))
                        .child("⏪ -5s"),
                )
                .child(
                    div()
                        .id("player-fwd-5s-btn")
                        .px_2p5()
                        .py_1p5()
                        .rounded_sm()
                        .bg(rgb(MacTheme::SURFACE_HOVER))
                        .text_xs()
                        .text_color(rgb(MacTheme::TEXT_PRIMARY))
                        .cursor_pointer()
                        .on_click(cx.listener(|app, _, _, cx| {
                            app.step_modal_playback(5.0, cx);
                        }))
                        .child("⏩ +5s"),
                );

            let seek_pills = div()
                .flex()
                .items_center()
                .gap_1()
                .child(
                    div()
                        .id("player-seek-0")
                        .px_2()
                        .py_1()
                        .rounded_sm()
                        .bg(rgb(MacTheme::SURFACE))
                        .text_xs()
                        .text_color(rgb(MacTheme::TEXT_SECONDARY))
                        .cursor_pointer()
                        .on_click(cx.listener(|app, _, _, cx| {
                            app.seek_modal_playback(0.0, cx);
                        }))
                        .child("0%"),
                )
                .child(
                    div()
                        .id("player-seek-25")
                        .px_2()
                        .py_1()
                        .rounded_sm()
                        .bg(rgb(MacTheme::SURFACE))
                        .text_xs()
                        .text_color(rgb(MacTheme::TEXT_SECONDARY))
                        .cursor_pointer()
                        .on_click(cx.listener(|app, _, _, cx| {
                            app.seek_modal_playback(0.25, cx);
                        }))
                        .child("25%"),
                )
                .child(
                    div()
                        .id("player-seek-50")
                        .px_2()
                        .py_1()
                        .rounded_sm()
                        .bg(rgb(MacTheme::SURFACE))
                        .text_xs()
                        .text_color(rgb(MacTheme::TEXT_SECONDARY))
                        .cursor_pointer()
                        .on_click(cx.listener(|app, _, _, cx| {
                            app.seek_modal_playback(0.5, cx);
                        }))
                        .child("50%"),
                )
                .child(
                    div()
                        .id("player-seek-75")
                        .px_2()
                        .py_1()
                        .rounded_sm()
                        .bg(rgb(MacTheme::SURFACE))
                        .text_xs()
                        .text_color(rgb(MacTheme::TEXT_SECONDARY))
                        .cursor_pointer()
                        .on_click(cx.listener(|app, _, _, cx| {
                            app.seek_modal_playback(0.75, cx);
                        }))
                        .child("75%"),
                )
                .child(
                    div()
                        .id("player-seek-100")
                        .px_2()
                        .py_1()
                        .rounded_sm()
                        .bg(rgb(MacTheme::SURFACE))
                        .text_xs()
                        .text_color(rgb(MacTheme::TEXT_SECONDARY))
                        .cursor_pointer()
                        .on_click(cx.listener(|app, _, _, cx| {
                            app.seek_modal_playback(1.0, cx);
                        }))
                        .child("100%"),
                );

            let speed_and_time = div()
                .flex()
                .items_center()
                .gap_3()
                .child(
                    div()
                        .id("player-cycle-speed-btn")
                        .px_2p5()
                        .py_1p5()
                        .rounded_sm()
                        .bg(rgb(MacTheme::ACCENT_BLUE))
                        .text_xs()
                        .font_weight(FontWeight::BOLD)
                        .text_color(rgb(0xffffff))
                        .cursor_pointer()
                        .on_click(cx.listener(|app, _, _, cx| {
                            app.cycle_modal_playback_speed(cx);
                        }))
                        .child(format!("⚡ {speed_label}")),
                )
                .child(
                    div()
                        .text_xs()
                        .font_weight(FontWeight::BOLD)
                        .text_color(rgb(MacTheme::TEXT_PRIMARY))
                        .child(time_label),
                );

            controls_bar = controls_bar
                .child(playback_btns)
                .child(seek_pills)
                .child(speed_and_time);
            player_body = player_body.child(controls_bar);

            // Replay Terminal Screen
            let mut screen_div = div()
                .id("player-screen-box")
                .p_3()
                .rounded_lg()
                .bg(rgb(MacTheme::CONTENT_BG))
                .border_1()
                .border_color(rgb(MacTheme::SEPARATOR))
                .min_h(px(240.0))
                .max_h(px(320.0))
                .overflow_y_scroll()
                .flex()
                .flex_col()
                .gap_1();

            if let Some(ref replay_term) = modal.replay_terminal {
                let rows = replay_term.grid().rows();
                for r in 0..rows {
                    if let Some(spans) = replay_term.row_spans(r) {
                        screen_div = screen_div.child(crate::render_terminal_spans(spans, 18.0));
                    }
                }
            } else if modal.screen_output_buffer.is_empty() {
                screen_div = screen_div.child(
                    div()
                        .text_xs()
                        .text_color(rgb(MacTheme::TEXT_TERTIARY))
                        .child("[Ready to play. Click ▶ Play or seek to a timestamp.]"),
                );
            } else {
                for (l_idx, line) in modal.screen_output_buffer.lines().enumerate() {
                    screen_div = screen_div.child(
                        div()
                            .id(("screen-line", l_idx))
                            .text_xs()
                            .font_family(crate::MONOSPACE_FONT)
                            .text_color(rgb(MacTheme::TEXT_PRIMARY))
                            .child(if line.is_empty() { " " } else { line }.to_string()),
                    );
                }
            }
            player_body = player_body.child(screen_div);
        } else {
            player_body = player_body.child(
                div()
                    .id("player-empty-prompt")
                    .p_6()
                    .rounded_md()
                    .bg(rgb(MacTheme::INPUT_BG))
                    .border_1()
                    .border_color(rgb(MacTheme::SEPARATOR))
                    .flex()
                    .flex_col()
                    .items_center()
                    .gap_2()
                    .child(
                        div()
                            .text_sm()
                            .font_weight(FontWeight::BOLD)
                            .text_color(rgb(MacTheme::TEXT_PRIMARY))
                            .child("No recording selected for playback"),
                    )
                    .child(
                        div()
                            .text_xs()
                            .text_color(rgb(MacTheme::TEXT_TERTIARY))
                            .child("Go back and choose a recording to replay."),
                    ),
            );
        }

        player_body
    }
}
