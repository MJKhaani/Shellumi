//! Desktop snippets page.
use super::*;

impl Shellumi {
    pub(super) fn snippets_page(&self, cx: &mut Context<Self>) -> gpui::Div {
        use super::public_inventory::{
            inventory_grid, inventory_name_cell, inventory_table, inventory_table_row,
            inventory_text_cell,
        };
        let list_mode = self.desktop.snippets_list;
        use crate::ui::icon::{Icon, IconName};
        use shellumi_ui::components::button::{AppButton, ButtonSize, ButtonVariant};

        let action_bar = inventory_toolbar(
            "snippets-action-bar",
            AppButton::responsive_toolbar(
                "new-snippet",
                Icon::new(IconName::Snippets).size(20.0),
                "New snippet",
                ButtonVariant::Primary,
                false,
                false,
            )
            .on_click(cx.listener(|app, _, _, cx| {
                app.open_snippet_inspector_mode(
                    None,
                    crate::ui::inspector::InspectorMode::Create,
                    cx,
                );
            })),
            action_group()
                .child(
                    icon_button("import-snippets", "import", "Import snippet package").on_click(
                        cx.listener(|app, _, _, cx| {
                            app.edit_library_item(EditorKind::Import, None, cx)
                        }),
                    ),
                )
                .child(inventory_view_toggle(
                    "snippets-view-toggle",
                    list_mode,
                    crate::app_appearance::InventorySection::Snippets,
                    cx,
                )),
        );
        let mut packages = panel()
            .w(px(150.0))
            .min_w(px(110.0))
            .flex_shrink_0()
            .flex()
            .flex_col()
            .gap_1()
            .child(
                div()
                    .flex()
                    .items_center()
                    .gap_1p5()
                    .child(
                        if let Some(p) = crate::resolve_icon_path("tags", false, 32) {
                            div()
                                .w(px(14.0))
                                .h(px(14.0))
                                .child(gpui::img(p).size_full())
                                .into_any_element()
                        } else {
                            div().into_any_element()
                        },
                    )
                    .child(
                        div()
                            .text_xs()
                            .font_weight(FontWeight::BOLD)
                            .text_color(rgb(MacTheme::TEXT_TERTIARY))
                            .child("PACKAGES"),
                    ),
            )
            .child(
                button("all-snippets", "All snippets")
                    .bg(if self.desktop.snippet_tag.is_none() {
                        rgb(MacTheme::ACCENT_BLUE)
                    } else {
                        rgb(MacTheme::INPUT_BG)
                    })
                    .text_color(if self.desktop.snippet_tag.is_none() {
                        rgb(0xffffff)
                    } else {
                        rgb(MacTheme::TEXT_PRIMARY)
                    })
                    .on_click(cx.listener(|app, _, _, cx| {
                        app.desktop.snippet_tag = None;
                        cx.notify();
                    })),
            );
        let mut tags: Vec<_> = self.snippets.iter().flat_map(|s| s.tags.iter()).collect();
        tags.sort();
        tags.dedup();
        for (index, tag) in tags.iter().enumerate() {
            let tag = (*tag).clone();
            let selected_tag = tag.clone();
            let is_sel = self.desktop.snippet_tag.as_deref() == Some(&tag);
            packages = packages.child(
                button(("snippet-tag", index), tag)
                    .bg(if is_sel {
                        rgb(MacTheme::ACCENT_BLUE)
                    } else {
                        rgb(MacTheme::INPUT_BG)
                    })
                    .text_color(if is_sel {
                        rgb(0xffffff)
                    } else {
                        rgb(MacTheme::TEXT_PRIMARY)
                    })
                    .on_click(cx.listener(move |app, _, _, cx| {
                        app.desktop.snippet_tag = Some(selected_tag.clone());
                        cx.notify();
                    })),
            );
        }
        let query = self.desktop.search.read(cx).value().trim().to_lowercase();
        let snippets: Vec<_> = self
            .snippets
            .iter()
            .filter(|s| {
                self.desktop
                    .snippet_tag
                    .as_ref()
                    .is_none_or(|tag| s.tags.contains(tag))
                    && (query.is_empty()
                        || s.name.to_lowercase().contains(&query)
                        || s.command.to_lowercase().contains(&query))
            })
            .collect();
        let selected = snippets
            .iter()
            .copied()
            .find(|s| Some(s.id) == self.desktop.selected_snippet)
            .or_else(|| snippets.first().copied());
        let mut collection = if list_mode {
            inventory_table(&["NAME", "TAGS"])
        } else {
            inventory_grid()
        };
        for snippet in snippets {
            let id = snippet.id;
            let is_sel = selected.is_some_and(|s| s.id == id);
            let tags = snippet.tags.join(" · ");
            if list_mode {
                collection = collection.child(
                    inventory_table_row(is_sel)
                        .id(("snippet-table-row", id as u64))
                        .cursor_pointer()
                        .hover(|s| s.bg(rgb(MacTheme::SURFACE_HOVER)))
                        .on_click(cx.listener(move |app, _, _, cx| {
                            app.desktop.selected_snippet = Some(id);
                            cx.notify();
                        }))
                        .child(inventory_name_cell("edit", snippet.name.clone()))
                        .child(inventory_text_cell(tags)),
                );
            } else {
                collection = collection.child(
                    div()
                        .id(("snippet-grid-card", id as u64))
                        .w(px(230.0))
                        .max_w_full()
                        .min_w_0()
                        .flex_shrink_0()
                        .p_3()
                        .rounded_xl()
                        .border_1()
                        .border_color(rgb(if is_sel {
                            MacTheme::ACCENT_BLUE
                        } else {
                            MacTheme::BORDER
                        }))
                        .bg(rgb(if is_sel {
                            MacTheme::SURFACE_ACTIVE
                        } else {
                            MacTheme::SURFACE
                        }))
                        .flex()
                        .flex_col()
                        .gap_2()
                        .cursor_pointer()
                        .hover(|s| s.bg(rgb(MacTheme::SURFACE_HOVER)))
                        .on_click(cx.listener(move |app, _, _, cx| {
                            app.desktop.selected_snippet = Some(id);
                            cx.notify();
                        }))
                        .child(
                            div()
                                .w_full()
                                .text_sm()
                                .font_weight(FontWeight::SEMIBOLD)
                                .text_color(rgb(MacTheme::TEXT_PRIMARY))
                                .truncate()
                                .child(snippet.name.clone()),
                        )
                        .child(
                            div()
                                .w_full()
                                .text_xs()
                                .text_color(rgb(MacTheme::TEXT_SECONDARY))
                                .truncate()
                                .child(tags),
                        ),
                );
            }
        }
        let list = panel()
            .w(px(280.0))
            .max_w_full()
            .min_w_0()
            .flex_shrink_0()
            .flex()
            .flex_col()
            .gap_2()
            .child(self.desktop.search.clone())
            .child(collection);
        let mut editor = panel().flex_1().min_w_0().flex().flex_col().gap_3();
        if let Some(snippet) = selected {
            let id = snippet.id;
            let name = snippet.name.clone();
            let command = snippet.command.clone();
            let export = serde_json::to_string_pretty(&vec![shellumi_core::Snippet {
                name: snippet.name.clone(),
                command: snippet.command.clone(),
                description: snippet.description.clone(),
                tags: snippet.tags.clone(),
                variables: snippet.variables.clone(),
            }])
            .unwrap_or_default();
            editor =
                editor
                    .child(
                        div()
                            .flex()
                            .justify_between()
                            .items_center()
                            .child(heading(snippet.name.clone()))
                            .child(button_icon("edit-snippet", "edit", "Edit").on_click(
                                cx.listener(move |app, _, _, cx| {
                                    app.open_snippet_inspector_mode(
                                        Some(id),
                                        crate::ui::inspector::InspectorMode::Edit,
                                        cx,
                                    );
                                }),
                            )),
                    )
                    .child(muted(snippet.description.clone().unwrap_or_default()))
                    .child(muted(snippet.tags.join(" · ")))
                    .child(
                        div()
                            .min_h(px(260.0))
                            .p_4()
                            .rounded_lg()
                            .bg(rgb(MacTheme::CODE_BG))
                            .border_1()
                            .border_color(rgb(MacTheme::BORDER))
                            .font_family(MONOSPACE_FONT)
                            .text_sm()
                            .text_color(rgb(MacTheme::TEXT_PRIMARY))
                            .children(snippet.command.lines().enumerate().map(|(i, line)| {
                                div()
                                    .flex()
                                    .gap_3()
                                    .child(
                                        div()
                                            .w(px(28.0))
                                            .text_color(rgb(MacTheme::TEXT_TERTIARY))
                                            .child(format!("{}", i + 1)),
                                    )
                                    .child(
                                        div()
                                            .text_color(if i == 0 && line.starts_with('#') {
                                                rgb(MacTheme::SUCCESS)
                                            } else {
                                                rgb(MacTheme::TEXT_PRIMARY)
                                            })
                                            .child(line.to_owned()),
                                    )
                            })),
                    )
                    .child(muted(format!(
                        "{} template parameters · execution always requires your action",
                        snippet.variables.len()
                    )))
                    .child(
                        div()
                            .flex()
                            .flex_wrap()
                            .gap_2()
                            .child(button("copy-snippet", "Copy").on_click(cx.listener(
                                move |_, _, _, cx| {
                                    cx.write_to_clipboard(gpui::ClipboardItem::new_string(
                                        command.clone(),
                                    ))
                                },
                            )))
                            .child(button("export-snippet", "Copy JSON package").on_click(
                                cx.listener(move |_, _, _, cx| {
                                    cx.write_to_clipboard(gpui::ClipboardItem::new_string(
                                        export.clone(),
                                    ))
                                }),
                            ))
                            .child(button("paste-snippet", "Paste into terminal").on_click(
                                cx.listener(move |app, _, window, cx| {
                                    if app.active_tab_idx.is_none() {
                                        app.desktop.message =
                                            Some("Open a terminal session first.".into());
                                        cx.notify();
                                    } else {
                                        app.page = None;
                                        app.insert_snippet(id, false, cx);
                                        window.focus(&app.focus);
                                    }
                                }),
                            ))
                            .child(primary("run-snippet", "Run…").on_click(cx.listener(
                                move |app, _, _, cx| {
                                    if app.active_tab_idx.is_none() {
                                        app.desktop.message = Some(
                                            "Open a terminal session before running a snippet."
                                                .into(),
                                        );
                                        cx.notify();
                                    } else {
                                        app.open_snippet_modal_for_run(id, cx);
                                    }
                                },
                            )))
                            .child(
                                button("delete-snippet", "Delete")
                                    .border_color(rgb(MacTheme::DANGER))
                                    .text_color(rgb(MacTheme::DANGER))
                                    .on_click(cx.listener(move |app, _, _, cx| {
                                        app.desktop.confirm = Some((
                                            format!("Delete snippet '{name}'?"),
                                            Command::DeleteSnippet(id),
                                        ));
                                        cx.notify();
                                    })),
                            ),
                    );
        }
        let content = if self.can_import_starter_snippets() {
            let importing =
                self.desktop.starter_snippets_import_generation == Some(self.vault_load_generation);
            self.vault_inventory_empty(
                IconName::Snippets,
                "No snippets yet",
                "Start with 12 read-only commands for PowerShell, CMD, Bash, and Zsh. Importing won't run them.",
            ).child(
                if importing {
                    AppButton::disabled("Importing…", ButtonSize::Md).into_any_element()
                } else {
                    AppButton::responsive_toolbar(
                        "import-starter-snippets",
                        Icon::new(IconName::Snippets).size(16.0),
                        "Import starter snippets",
                        ButtonVariant::Secondary,
                        false,
                        false,
                    )
                    .on_click(cx.listener(|app, _, _, cx| app.import_starter_snippets(cx)))
                    .into_any_element()
                },
            )
        } else if self.snippets.is_empty() {
            self.vault_inventory_empty(
                IconName::Snippets,
                "No snippets yet",
                "Create a snippet to reuse commands, scripts, and templates.",
            )
        } else if selected.is_none() {
            div()
                .size_full()
                .min_h_0()
                .flex()
                .gap_3()
                .child(packages)
                .child(
                    div()
                        .min_w_0()
                        .flex_1()
                        .flex()
                        .flex_col()
                        .gap_2()
                        .child(self.desktop.search.clone())
                        .child(div().min_h_0().flex_1().child(
                            shellumi_ui::components::empty_state::empty_state(
                                Icon::new(IconName::Snippets).size(28.0),
                                "No matching snippets",
                                "Try a different search or select All snippets.",
                            ),
                        )),
                )
        } else {
            div()
                .flex()
                .items_start()
                .flex_wrap()
                .gap_3()
                .child(packages)
                .child(list)
                .child(editor)
        };
        let content_scroll = div()
            .id("snippets-content-scroll")
            .flex_1()
            .min_h_0()
            .overflow_y_scroll()
            .p_6()
            .child(content);

        div()
            .flex_1()
            .min_w_0()
            .h_full()
            .flex()
            .flex_col()
            .bg(rgb(MacTheme::CONTENT_BG))
            .child(action_bar)
            .child(content_scroll)
    }
    pub(super) fn open_snippet_modal_for_run(&mut self, id: i64, cx: &mut Context<Self>) {
        let Some(snippet) = self.snippets.iter().find(|s| s.id == id).cloned() else {
            return;
        };
        self.page = None;
        self.open_snippet_modal(&snippet, true, cx);
    }
}
