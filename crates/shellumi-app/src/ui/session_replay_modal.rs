//! Playback controls and terminal canvas for the Session Logs page.
use super::*;
use shellumi_ui::{
    components::{
        button::{AppButton, ButtonSize, ButtonVariant},
        notice::{notice_card, NoticeKind},
        timeline::{playback_timeline, TimelineAction},
    },
    theme::{neutral_badge_colors, separator, text_primary, text_secondary},
};

impl Shellumi {
    pub(crate) fn render_recording_player(
        &self,
        modal: &SessionReplayModalState,
        cx: &mut Context<Self>,
    ) -> gpui::Div {
        let body = div().flex_1().min_h_0().min_w_0().flex().flex_col().gap_3();
        let Some(record) = modal.current_recording.as_ref() else {
            return body.child(notice_card(
                NoticeKind::Info,
                None,
                "Go back and choose a recording to replay.",
            ));
        };
        let Some(engine) = modal.playback_engine.as_ref() else {
            return body.child(notice_card(NoticeKind::Info, None, "Preparing replay…"));
        };

        let is_playing = engine.status() == PlaybackStatus::Playing;
        let (badge_bg, badge_fg) = neutral_badge_colors();
        let status = match engine.status() {
            PlaybackStatus::Playing => "Playing",
            PlaybackStatus::Paused => "Paused",
            PlaybackStatus::Completed => "Finished",
            PlaybackStatus::Stopped => "Ready",
        };
        let header = div()
            .flex()
            .items_start()
            .justify_between()
            .gap_2()
            .flex_shrink_0()
            .child(
                div()
                    .flex_1()
                    .min_w_0()
                    .flex()
                    .flex_col()
                    .gap_1()
                    .child(
                        div()
                            .text_sm()
                            .font_weight(FontWeight::SEMIBOLD)
                            .text_color(text_primary())
                            .truncate()
                            .child(record.title.clone()),
                    )
                    .child(
                        div()
                            .text_xs()
                            .text_color(text_secondary())
                            .truncate()
                            .child(format!(
                                "{} events · {}",
                                record.event_count, record.recorded_at
                            )),
                    ),
            )
            .child(
                div()
                    .flex_shrink_0()
                    .px_2()
                    .py_1()
                    .rounded_md()
                    .bg(badge_bg)
                    .text_color(badge_fg)
                    .text_xs()
                    .child(status),
            );

        let controls = div()
            .flex()
            .flex_wrap()
            .items_center()
            .gap_2()
            .child(
                AppButton::sized(
                    "replay-play-pause",
                    if is_playing { "Pause" } else { "Play" },
                    ButtonVariant::Primary,
                    ButtonSize::Sm,
                )
                .on_click(cx.listener(|app, _, _, cx| app.toggle_modal_playback(cx))),
            )
            .child(
                AppButton::sized(
                    "replay-back-five",
                    "−5 s",
                    ButtonVariant::Secondary,
                    ButtonSize::Sm,
                )
                .on_click(cx.listener(|app, _, _, cx| app.step_modal_playback(-5.0, cx))),
            )
            .child(
                AppButton::sized(
                    "replay-forward-five",
                    "+5 s",
                    ButtonVariant::Secondary,
                    ButtonSize::Sm,
                )
                .on_click(cx.listener(|app, _, _, cx| app.step_modal_playback(5.0, cx))),
            )
            .child(
                AppButton::sized(
                    "replay-speed",
                    engine.speed().display_label(),
                    ButtonVariant::Secondary,
                    ButtonSize::Sm,
                )
                .on_click(cx.listener(|app, _, _, cx| app.cycle_modal_playback_speed(cx))),
            );
        let timeline = div()
            .flex_shrink_0()
            .flex()
            .flex_col()
            .gap_1()
            .child(
                div()
                    .flex()
                    .flex_wrap()
                    .items_center()
                    .justify_between()
                    .gap_2()
                    .child(controls)
                    .child(
                        div()
                            .flex_shrink_0()
                            .text_xs()
                            .text_color(text_secondary())
                            .child(engine.formatted_time()),
                    ),
            )
            .child(playback_timeline(
                engine.progress_fraction(),
                self.replay_timeline_focus.clone(),
                cx.listener(|app, action: &TimelineAction, _, cx| match *action {
                    TimelineAction::Seek(fraction) => app.seek_modal_playback(fraction, cx),
                    TimelineAction::SkipSeconds(delta) => app.step_modal_playback(delta, cx),
                    TimelineAction::TogglePlayback => app.toggle_modal_playback(cx),
                }),
            ));

        let prefs = &self.desktop.preferences;
        let palette = crate::terminal_theme::Palette::from(prefs.terminal_theme);
        let line_height = prefs.terminal_line_height();
        let terminal_font = crate::terminal_fonts::effective(prefs.terminal_font);
        let font_size = px(prefs.terminal_font_size as f32);
        let text_system = cx.text_system();
        let font_id = text_system.resolve_font(&gpui::font(terminal_font));
        let cell_width = text_system
            .advance(font_id, font_size, 'M')
            .map_or(font_size * 0.6, |advance| advance.width);
        let mut canvas = div()
            .id("player-screen-box")
            .track_scroll(&self.replay_screen_scroll)
            .flex_1()
            .min_h_0()
            .min_w_0()
            .overflow_x_scroll()
            .overflow_y_scroll()
            .p_3()
            .rounded_lg()
            .border_1()
            .border_color(separator())
            .bg(gpui::rgb(palette.background))
            .text_color(gpui::rgb(palette.foreground))
            .font_family(terminal_font)
            .text_size(font_size)
            .line_height(px(line_height))
            .flex()
            .flex_col();

        if let Some(terminal) = &modal.replay_terminal {
            // Keep recorded columns on the same row when the viewport is
            // narrower than the original terminal.
            let recorded_width = cell_width * terminal.grid().cols() as f32;
            for row in 0..terminal.grid().rows() {
                if let Some(spans) = terminal.row_spans(row) {
                    canvas = canvas.child(
                        crate::render_themed_terminal_spans(spans, line_height, palette)
                            .min_w(recorded_width),
                    );
                }
            }
        } else {
            canvas = canvas.child(
                div()
                    .text_sm()
                    .child("Press Play or choose a point on the timeline."),
            );
        }
        body.child(header).child(timeline).child(canvas)
    }
}
