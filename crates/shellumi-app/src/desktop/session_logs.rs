//! Session recordings use the same inventory shell as other desktop libraries.
use super::{
    action_group, icon_button, inventory_toolbar, inventory_view_toggle, muted, panel,
    public_inventory::{
        inventory_grid, inventory_name_cell, inventory_table, inventory_table_row,
        inventory_text_cell,
    },
};
use crate::{Context, MacTheme, SessionReplayTab, Shellumi};
use gpui::{div, prelude::*, px, Div, FontWeight, SharedString, Styled};
use shellumi_core::SessionRecordingSummary;
use shellumi_ui::{
    components::{
        button::{AppButton, ButtonSize, ButtonVariant},
        notice::{notice_card, NoticeKind},
    },
    theme::{rgb, text_primary},
};

impl Shellumi {
    pub(super) fn session_logs_page(&self, cx: &mut Context<Self>) -> Div {
        let viewer = self.session_replay_modal.as_ref();
        let replaying =
            viewer.is_some_and(|state| state.active_tab == SessionReplayTab::ReplayPlayer);
        let list = self.desktop.recordings_list;
        let toolbar = inventory_toolbar(
            "session-logs-toolbar",
            div()
                .flex()
                .items_center()
                .gap_3()
                .when(replaying, |left| {
                    left.child(
                        AppButton::new(
                            "recordings-back",
                            "Back to recordings",
                            ButtonVariant::Secondary,
                        )
                        .on_click(cx.listener(|app, _, window, cx| {
                            if app.return_to_recordings(cx) {
                                window.focus(&app.focus);
                            }
                        })),
                    )
                })
                .child(
                    div()
                        .text_sm()
                        .font_weight(FontWeight::SEMIBOLD)
                        .text_color(text_primary())
                        .child(if replaying { "Replay" } else { "Session Logs" }),
                ),
            action_group().when(viewer.is_some() && !replaying, |right| {
                right
                    .child(
                        icon_button("recordings-refresh", "refresh", "Refresh recordings")
                            .on_click(
                                cx.listener(|app, _, _, cx| app.refresh_session_recordings(cx)),
                            ),
                    )
                    .child(inventory_view_toggle(
                        "recordings-view-toggle",
                        list,
                        crate::app_appearance::InventorySection::Recordings,
                        cx,
                    ))
            }),
        );
        let mut content = div()
            .id("recordings-page-content")
            .flex_1()
            .min_h_0()
            .min_w_0()
            .when(!replaying, |region| region.overflow_y_scroll())
            .flex()
            .flex_col()
            .gap_3()
            .p_6();
        if let Some(state) = viewer {
            if let Some(note) = state.status_notification.as_ref() {
                let kind = if note.starts_with("Export failed:")
                    || note.starts_with("Could not")
                    || note.starts_with("Failed")
                {
                    NoticeKind::Error
                } else {
                    NoticeKind::Info
                };
                content = content.child(notice_card(kind, None, note.clone()));
            }
            if replaying {
                content = content.child(self.render_recording_player(state, cx));
            } else {
                for failed in self
                    .failed_recordings
                    .iter()
                    .filter(|f| f.vault_id == self.active_vault_id)
                {
                    let retry = failed.record.id.clone();
                    let discard = retry.clone();
                    content = content.child(
                        div()
                            .flex()
                            .flex_wrap()
                            .items_center()
                            .gap_2()
                            .child(div().flex_1().min_w_0().child(notice_card(
                                NoticeKind::Warning,
                                None,
                                format!(
                                    "Recording “{}” was not saved. Retry to recover it.",
                                    failed.record.title
                                ),
                            )))
                            .child(
                                AppButton::new(
                                    (
                                        gpui::ElementId::from("recording-retry"),
                                        SharedString::from(retry.clone()),
                                    ),
                                    "Retry save",
                                    ButtonVariant::Secondary,
                                )
                                .on_click(cx.listener(
                                    move |app, _, _, cx| {
                                        app.retry_failed_recording(retry.clone(), cx)
                                    },
                                )),
                            )
                            .child(
                                AppButton::new(
                                    (
                                        gpui::ElementId::from("recording-discard"),
                                        SharedString::from(discard.clone()),
                                    ),
                                    "Discard",
                                    ButtonVariant::Danger,
                                )
                                .on_click(cx.listener(
                                    move |app, _, _, cx| {
                                        app.discard_failed_recording(discard.clone(), cx)
                                    },
                                )),
                            ),
                    );
                }
                let query = self
                    .desktop
                    .recording_search
                    .read(cx)
                    .value()
                    .trim()
                    .to_lowercase();
                let records: Vec<_> = state
                    .recordings
                    .iter()
                    .filter(|record| {
                        query.is_empty()
                            || record.title.to_lowercase().contains(&query)
                            || record.id.to_lowercase().contains(&query)
                    })
                    .collect();
                if records.is_empty() {
                    if state.list_loading {
                        content = content.child(muted("Loading recordings…"));
                    } else if state.recordings.is_empty() && state.status_notification.is_some() {
                        content = content.child(muted("No recordings to display."));
                    } else {
                        let (title, detail) = if state.recordings.is_empty() {
                            (
                                "No recordings yet",
                                "Use Record in a terminal pane to start a recording.",
                            )
                        } else {
                            ("No matching recordings", "Try a different search.")
                        };
                        content = content.child(div().min_h_0().flex_1().child(
                            shellumi_ui::components::empty_state::empty_state(
                                crate::ui::icon::render_icon("session_replay", false, 28.0),
                                title,
                                detail,
                            ),
                        ));
                    }
                } else if list {
                    let mut rows =
                        inventory_table(&["Recording", "Duration", "Recorded", "Actions"]);
                    for record in records {
                        rows = rows.child(
                            inventory_table_row(false)
                                .id((
                                    gpui::ElementId::from("recording-row"),
                                    SharedString::from(record.id.clone()),
                                ))
                                .child(inventory_name_cell("session_replay", record.title.clone()))
                                .child(inventory_text_cell(record.formatted_duration()))
                                .child(inventory_text_cell(record.recorded_at.clone()))
                                .child(
                                    div()
                                        .min_w_0()
                                        .flex_1()
                                        .child(self.recording_actions(record, cx)),
                                ),
                        );
                    }
                    content = content.child(rows);
                } else {
                    let mut cards = inventory_grid();
                    for record in records {
                        cards = cards.child(
                            panel()
                                .id((
                                    gpui::ElementId::from("recording-card"),
                                    SharedString::from(record.id.clone()),
                                ))
                                .w(px(296.0))
                                .max_w_full()
                                .flex()
                                .flex_col()
                                .gap_2()
                                .child(div().flex().child(inventory_name_cell(
                                    "session_replay",
                                    record.title.clone(),
                                )))
                                .child(muted(format!(
                                    "{} · {}",
                                    record.formatted_duration(),
                                    record.formatted_size()
                                )))
                                .child(muted(record.recorded_at.clone()))
                                .child(self.recording_actions(record, cx)),
                        );
                    }
                    content = content.child(cards);
                }
            }
        } else {
            content = content.child(notice_card(
                NoticeKind::Info,
                None,
                "Unlock the active vault to access session recordings.",
            ));
        }
        div()
            .flex_1()
            .min_w_0()
            .min_h_0()
            .flex()
            .flex_col()
            .bg(rgb(MacTheme::CONTENT_BG))
            .child(toolbar)
            .when(
                viewer.is_some_and(|state| !replaying && !state.recordings.is_empty()),
                |page| {
                    page.child(
                        div()
                            .px_6()
                            .py_2()
                            .child(self.desktop.recording_search.clone()),
                    )
                },
            )
            .child(content)
    }

    fn recording_actions(&self, record: &SessionRecordingSummary, cx: &mut Context<Self>) -> Div {
        let play = record.id.clone();
        let export = play.clone();
        let delete = play.clone();
        action_group()
            .child(
                AppButton::sized(
                    (
                        gpui::ElementId::from("recording-play"),
                        SharedString::from(play.clone()),
                    ),
                    "Play",
                    ButtonVariant::Secondary,
                    ButtonSize::Sm,
                )
                .on_click(cx.listener(move |app, _, window, cx| {
                    window.focus(&app.focus);
                    app.select_and_load_recording_for_playback(play.clone(), cx);
                })),
            )
            .child(
                icon_button("recording-export", "export", "Export recording").on_click(
                    cx.listener(move |app, _, _, cx| {
                        app.export_session_recording_ui(export.clone(), cx)
                    }),
                ),
            )
            .child(
                icon_button("recording-delete", "delete", "Delete recording").on_click(
                    cx.listener(move |app, _, _, cx| {
                        app.delete_session_recording_ui(delete.clone(), cx)
                    }),
                ),
            )
    }
}
