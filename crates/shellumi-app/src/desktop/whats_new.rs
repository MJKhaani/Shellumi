//! In-app release notes presented only after the startup vault is usable.
use super::*;
use crate::whats_new::{record_startup, section, CHANGELOG, VERSION};

const NOTES_MAX_WIDTH: f32 = 760.0;

impl Shellumi {
    pub(crate) fn maybe_show_whats_new_at_startup(&mut self, cx: &mut Context<Self>) {
        let (Some(existing), Some(database)) = (
            self.desktop.whats_new_existing_install.take(),
            self.database.clone(),
        ) else {
            return;
        };
        let startup_page = self.page;
        let generation = self.vault_load_generation;
        let task = cx
            .background_executor()
            .spawn(async move { record_startup(&database, existing) });
        cx.spawn(async move |entity, cx| match task.await {
            Ok(true) => {
                let _ = entity.update(cx, |app, cx| {
                    // Don't take over after the user has started a different
                    // task or if the startup vault context has changed.
                    if app.vault_load_generation != generation
                        || app.page != startup_page
                        || !app.tabs.is_empty()
                        || !matches!(&app.hosts, HostState::Loaded(_))
                        || app.inspector_coordinator.is_open()
                        || app.desktop.message.is_some()
                    {
                        return;
                    }
                    app.desktop.whats_new_return_page = startup_page.unwrap_or("Hosts");
                    app.navigate_page("What's New", None, cx);
                    tracing::debug!("Opened bundled release notes after startup");
                });
            }
            Ok(false) => {}
            Err(error) => tracing::warn!(%error, "Could not record the version for release notes"),
        })
        .detach();
    }

    pub(super) fn whats_new_page(&self, cx: &mut Context<Self>) -> gpui::Div {
        let (exact, lines) = section(CHANGELOG, VERSION);
        let mut notes = panel().flex().flex_col().gap_3();
        if lines.is_empty() {
            notes = notes.child(muted("No release notes were bundled with this build."));
        }
        for line in lines {
            notes = if let Some(title) = line.strip_prefix("### ") {
                notes.child(heading(title))
            } else if let Some(item) = line.strip_prefix("- ") {
                notes.child(
                    div()
                        .flex()
                        .gap_2()
                        .child(muted("•").flex_shrink_0())
                        .child(div().flex_1().min_w_0().text_sm().child(plain_text(item))),
                )
            } else {
                notes.child(muted(plain_text(line)))
            };
        }
        let return_page = self.desktop.whats_new_return_page;
        div()
            .flex()
            .flex_col()
            .flex_1()
            .min_h_0()
            .min_w_0()
            .items_center()
            .p_6()
            .child(
                div()
                    .flex()
                    .flex_col()
                    .flex_1()
                    .min_h_0()
                    .w_full()
                    .max_w(px(NOTES_MAX_WIDTH))
                    .gap_4()
                    .child(
                        div()
                            .flex()
                            .items_start()
                            .flex_shrink_0()
                            .gap_3()
                            .child(release_notes_title(if exact {
                                format!("Shellumi {VERSION}")
                            } else {
                                format!(
                                    "Shellumi {VERSION} · Unreleased notes bundled with this build"
                                )
                            }))
                            .child(
                                shellumi_ui::components::button::AppButton::new(
                                    "whats-new-done",
                                    "Done",
                                    shellumi_ui::components::button::ButtonVariant::Primary,
                                )
                                .on_click(cx.listener(move |app, _, window, cx| {
                                    app.navigate_page(return_page, Some(window), cx);
                                }))
                                .flex_shrink_0(),
                            ),
                    )
                    .child(
                        div()
                            .id("whats-new-notes")
                            .flex_1()
                            .min_h_0()
                            .overflow_y_scroll()
                            .child(notes),
                    ),
            )
    }
}

fn release_notes_title(version_label: String) -> gpui::Div {
    // GPUI measures unconstrained text at its minimum width inside this row.
    // Assign the title the space left by Done before its text wraps.
    div()
        .flex_1()
        .min_w_0()
        .flex()
        .flex_col()
        .gap_1()
        .child(heading("What's New").text_xl())
        .child(muted(version_label))
}

fn plain_text(line: &str) -> String {
    line.replace('`', "").replace("**", "")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn release_notes_title_takes_remaining_header_width() {
        let mut title = release_notes_title(
            "Shellumi 0.0.4-alpha · Unreleased notes bundled with this build".into(),
        );
        let style = title.style();
        assert_eq!(style.flex_grow, Some(1.0));
        assert_eq!(style.flex_shrink, Some(1.0));
    }
}
