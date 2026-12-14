//! Desktop Snippets inventory. Editing and execution live in the Inspector.
use super::*;
use crate::ui::icon::{Icon, IconName};
use crate::ui::inspector::InspectorMode;
use shellumi_core::snippet::{
    export_snippet_package, export_typed_snippet_package, snippet_package_name,
    visible_snippet_tags,
};
use shellumi_ui::components::action_icon::ActionIcon;
use shellumi_ui::components::button::{
    AppButton, AppTooltip, ButtonSize, ButtonVariant, IconButton,
};
use shellumi_ui::components::empty_state::{empty_state, empty_state_with_action};

/// Assigned snippets appear only in their named package. Ordinary tags
/// become group cards only for older snippets without a package assignment.
fn snippet_package_groups(tags: &[String]) -> std::collections::BTreeSet<String> {
    if let Some(name) = snippet_package_name(tags) {
        return std::iter::once(name).collect();
    }
    visible_snippet_tags(tags)
        .into_iter()
        .map(|tag| tag.trim().to_owned())
        .filter(|tag| !tag.is_empty() && tag.len() <= 128 && !tag.chars().any(char::is_control))
        .collect()
}

impl Shellumi {
    pub(super) fn snippets_page(&self, cx: &mut Context<Self>) -> gpui::Div {
        use super::public_inventory::{
            inventory_grid, inventory_name_cell, inventory_table, inventory_table_row,
            inventory_text_cell,
        };
        let list_mode = self.desktop.snippets_list;
        let query = self.desktop.search.read(cx).value().trim().to_lowercase();
        let specs: std::collections::BTreeMap<_, _> = self
            .snippet_package_specs
            .iter()
            .map(|package| (package.name.as_str(), package))
            .collect();
        let mut packages: std::collections::BTreeMap<_, _> = self
            .snippet_package_specs
            .iter()
            .map(|record| (record.name.clone(), (0usize, true)))
            .collect();
        for snippet in &self.snippets {
            let explicit_package = snippet_package_name(&snippet.tags);
            for group in snippet_package_groups(&snippet.tags) {
                let is_named = explicit_package.as_deref() == Some(group.as_str());
                if specs.contains_key(group.as_str()) && !is_named {
                    continue;
                }
                let (count, named) = packages.entry(group).or_default();
                *count += 1;
                *named |= is_named;
            }
        }
        let active_package = self
            .desktop
            .snippet_package
            .as_deref()
            .filter(|name| packages.contains_key(*name));
        let mut action_right = action_group()
            .child(
                div()
                    .w(px(220.0))
                    .min_w_0()
                    .child(self.desktop.search.clone()),
            )
            .child(
                icon_button("import-snippets", "import", "Import snippet package")
                    .on_click(cx.listener(|app, _, _, cx| app.pick_snippet_package(cx))),
            );
        if !self.legacy_snippet_ids().is_empty() {
            action_right = action_right.child(
                IconButton::styled(
                    "remove-legacy-snippets",
                    ActionIcon::Trash.render().into_any_element(),
                    "Remove legacy snippets",
                    ButtonVariant::Secondary,
                    false,
                )
                .on_click(cx.listener(|app, _, _, cx| {
                    let reviewed = app.legacy_snippet_ids();
                    if !reviewed.is_empty() {
                        app.delete_confirm = Some(crate::DeleteTarget::LegacySnippets {
                            vault_id: app.active_vault_id.clone(),
                            generation: app.vault_load_generation,
                            reviewed,
                        });
                        cx.notify();
                    }
                })),
            );
        }
        if let Some(name) = active_package {
            let name = name.to_owned();
            action_right = action_right.child(
                icon_button(
                    "export-snippets",
                    "export",
                    "Export selected package as JSON",
                )
                .on_click(cx.listener(move |app, _, _, cx| app.save_snippet_package(&name, cx))),
            );
        }
        let mut actions = action_group().child(
            AppButton::responsive_toolbar(
                "new-snippet",
                Icon::new(IconName::Snippets).size(20.0),
                "New snippet",
                ButtonVariant::Primary,
                false,
                false,
            )
            .on_click(cx.listener(|app, _, _, cx| {
                app.open_snippet_inspector_mode(None, InspectorMode::Create, cx);
            })),
        );
        if self.can_edit_snippet_packages() {
            actions = actions.child(
                AppButton::responsive_toolbar(
                    "new-snippet-package",
                    Icon::new(IconName::SnippetPackage).size(17.0),
                    "New package",
                    ButtonVariant::Secondary,
                    false,
                    false,
                )
                .on_click(cx.listener(|app, _, _, cx| {
                    app.open_package_inspector(None, InspectorMode::Create, cx)
                })),
            );
        }
        let action_bar = inventory_toolbar(
            "snippets-action-bar",
            actions,
            action_right.child(inventory_view_toggle(
                "snippets-view-toggle",
                list_mode,
                crate::app_appearance::InventorySection::Snippets,
                cx,
            )),
        );

        let mut collection = if list_mode {
            inventory_table(&["NAME", "PACKAGE", "TAGS"])
        } else {
            inventory_grid()
        };
        let mut matched = 0;
        for snippet in &self.snippets {
            let package = snippet_package_name(&snippet.tags);
            let tags = visible_snippet_tags(&snippet.tags).join(" · ");
            if active_package.is_some_and(|active| {
                if specs.contains_key(active) {
                    package.as_deref() != Some(active)
                } else {
                    !snippet_package_groups(&snippet.tags).contains(active)
                }
            }) || (!query.is_empty()
                && !snippet.name.to_lowercase().contains(&query)
                && !snippet.command.to_lowercase().contains(&query)
                && !snippet
                    .description
                    .as_deref()
                    .unwrap_or_default()
                    .to_lowercase()
                    .contains(&query)
                && !package
                    .as_deref()
                    .unwrap_or_default()
                    .to_lowercase()
                    .contains(&query)
                && !tags.to_lowercase().contains(&query))
            {
                continue;
            }
            matched += 1;
            let id = snippet.id;
            let selected = self.desktop.selected_snippet == Some(id);
            let open = cx.listener(move |app, _, _, cx| {
                app.open_snippet_inspector_mode(Some(id), InspectorMode::View, cx);
                if app.inspector_coordinator.is_open() {
                    app.desktop.selected_snippet = Some(id);
                }
                cx.notify();
            });
            let name = snippet.name.clone();
            if list_mode {
                collection = collection.child(
                    inventory_table_row(selected)
                        .id(("snippet-table-row", id as u64))
                        .cursor_pointer()
                        .hover(|s| s.bg(rgb(MacTheme::SURFACE_HOVER)))
                        .on_click(open)
                        .child(inventory_name_cell("snippets", name))
                        .child(inventory_text_cell(
                            package.unwrap_or_else(|| "Unassigned".into()),
                        ))
                        .child(inventory_text_cell(tags)),
                );
            } else {
                let detail = snippet
                    .description
                    .clone()
                    .filter(|s| !s.is_empty())
                    .or(package)
                    .unwrap_or(tags);
                collection = collection.child(
                    snippet_tile(
                        ("snippet-tile", id as u64),
                        IconName::Snippets,
                        SnippetCardText::new(name, detail),
                        selected,
                    )
                    .on_click(open),
                );
            }
        }
        let content = if self.can_import_starter_snippets() && packages.is_empty() {
            let importing =
                self.desktop.starter_snippets_import_generation == Some(self.vault_load_generation);
            let action = if importing {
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
            };
            empty_state_with_action(
                Icon::new(IconName::Snippets).size(28.0),
                "No snippets yet",
                "Start with 12 read-only commands for PowerShell, CMD, Bash, and Zsh. Importing won’t run them.",
                Some(action),
            )
        } else if self.snippets.is_empty() && packages.is_empty() {
            self.vault_inventory_empty(
                IconName::Snippets,
                "No snippets yet",
                "Create a reusable command, or import a snippet package.",
            )
        } else {
            let mut inventory = div()
                .flex()
                .flex_col()
                .gap_4()
                .min_w_0()
                .child(heading("Packages"));
            if packages.is_empty() {
                inventory = inventory.child(muted(
                    "Assign a package or tag in the snippet Inspector, or import a package.",
                ));
            } else {
                let mut tiles = inventory_grid().child(
                    snippet_tile(
                        "all-snippet-packages",
                        IconName::Snippets,
                        SnippetCardText::new(
                            "All snippets".into(),
                            format!("{} snippets", self.snippets.len()),
                        ),
                        active_package.is_none(),
                    )
                    .on_click(cx.listener(|app, _, _, cx| {
                        app.desktop.snippet_package = None;
                        cx.notify();
                    })),
                );
                for (index, (name, (count, named))) in packages.into_iter().enumerate() {
                    let has_record = specs.contains_key(name.as_str());
                    let selected = active_package == Some(name.as_str());
                    let mut detail = if count == 1 {
                        "1 snippet".into()
                    } else {
                        format!("{count} snippets")
                    };
                    if let Some(spec) = specs.get(name.as_str()) {
                        detail.push_str(" · ");
                        detail.push_str(
                            &crate::ui::inspector::snippet_package::compatibility_summary(
                                spec.compatibility,
                            ),
                        );
                    } else if !named {
                        detail.push_str(" · Tag group");
                    }
                    tiles = tiles.child(
                        snippet_tile(
                            ("snippet-package", index),
                            IconName::SnippetPackage,
                            SnippetCardText::new(name.clone(), detail),
                            selected,
                        )
                        .on_click(cx.listener(move |app, _, _, cx| {
                            if has_record {
                                app.open_package_inspector(
                                    Some(name.clone()),
                                    InspectorMode::View,
                                    cx,
                                );
                            } else {
                                app.desktop.snippet_package = Some(name.clone());
                                cx.notify();
                            }
                        })),
                    );
                }
                inventory = inventory.child(tiles);
            }
            inventory
                .child(heading(active_package.unwrap_or("Snippets").to_owned()))
                .child(if matched == 0 {
                    div().min_h(px(180.0)).child(empty_state(
                        Icon::new(IconName::Snippets).size(28.0),
                        "No matching snippets",
                        "Try a different search or select All snippets.",
                    ))
                } else {
                    collection
                })
        };

        div()
            .flex_1()
            .min_w_0()
            .h_full()
            .flex()
            .flex_col()
            .bg(rgb(MacTheme::CONTENT_BG))
            .child(action_bar)
            .child(
                div()
                    .id("snippets-content-scroll")
                    .flex_1()
                    .min_h_0()
                    .overflow_y_scroll()
                    .p_6()
                    .flex()
                    .flex_col()
                    .child(content),
            )
    }

    fn pick_snippet_package(&mut self, cx: &mut Context<Self>) {
        use std::io::Read;
        if self.unlock_vault_modal.is_some()
            || !self.active_vault_keys.contains_key(&self.active_vault_id)
        {
            self.desktop.message = Some("Unlock the active vault before importing.".into());
            cx.notify();
            return;
        }
        let vault = self.active_vault_id.clone();
        let generation = self.vault_load_generation;
        let picker = cx.prompt_for_paths(gpui::PathPromptOptions {
            files: true,
            directories: false,
            multiple: false,
            prompt: Some("Import Shellumi Snippet Package".into()),
        });
        cx.spawn(async move |app, cx| {
            let Ok(Ok(Some(paths))) = picker.await else {
                return;
            };
            let Some(path) = paths.into_iter().next() else {
                return;
            };
            let data = cx
                .background_executor()
                .spawn(async move {
                    const LIMIT: u64 = 4 * 1024 * 1024;
                    let file = std::fs::File::open(path)
                        .map_err(|_| "Could not open the snippet package.")?;
                    if !file
                        .metadata()
                        .map_err(|_| "Could not inspect the snippet package.")?
                        .is_file()
                    {
                        return Err("Choose a regular snippet package file.");
                    }
                    let mut text = String::new();
                    file.take(LIMIT + 1)
                        .read_to_string(&mut text)
                        .map_err(|_| "The snippet package must be a UTF-8 JSON file.")?;
                    if text.len() as u64 > LIMIT {
                        return Err("The snippet package is larger than 4 MiB.");
                    }
                    Ok(text)
                })
                .await;
            let _ = app.update(cx, |app, cx| {
                if app.active_vault_id != vault
                    || app.vault_load_generation != generation
                    || app.unlock_vault_modal.is_some()
                    || !app.active_vault_keys.contains_key(&vault)
                {
                    return;
                }
                match data {
                    Ok(json) => app.desktop_command(Command::ImportSnippets(json), cx),
                    Err(error) => {
                        tracing::warn!(reason = error, "Could not read selected snippet package");
                        app.desktop.message = Some(error.into());
                        cx.notify();
                    }
                }
            });
        })
        .detach();
    }

    fn save_snippet_package(&mut self, name: &str, cx: &mut Context<Self>) {
        use std::io::Write;
        if self.unlock_vault_modal.is_some()
            || !self.active_vault_keys.contains_key(&self.active_vault_id)
        {
            return;
        }
        let vault = self.active_vault_id.clone();
        let generation = self.vault_load_generation;
        let name = name.to_owned();
        let base = std::env::current_dir().unwrap_or_else(|_| ".".into());
        let picker = cx.prompt_for_new_path(&base, Some("package.shellumi-snippets.json"));
        cx.spawn(async move |app, cx| {
            let Ok(Ok(Some(path))) = picker.await else {
                return;
            };
            let package = app
                .update(cx, |app, _| {
                    if app.active_vault_id != vault
                        || app.vault_load_generation != generation
                        || app.unlock_vault_modal.is_some()
                        || !app.active_vault_keys.contains_key(&vault)
                    {
                        return None;
                    }
                    let spec = app
                        .snippet_package_specs
                        .iter()
                        .find(|package| package.name == name)
                        .cloned();
                    let snippets = app
                        .snippets
                        .iter()
                        .filter(|snippet| {
                            if spec.is_some() {
                                snippet_package_name(&snippet.tags).as_deref()
                                    == Some(name.as_str())
                            } else {
                                snippet_package_groups(&snippet.tags).contains(&name)
                            }
                        })
                        .map(|snippet| shellumi_core::Snippet {
                            name: snippet.name.clone(),
                            command: snippet.command.clone(),
                            description: snippet.description.clone(),
                            tags: snippet.tags.clone(),
                            variables: snippet.variables.clone(),
                        })
                        .collect::<Vec<_>>();
                    Some((spec, snippets))
                })
                .ok()
                .flatten();
            let Some((spec, package)) = package else {
                return;
            };
            let result = cx
                .background_executor()
                .spawn(async move {
                    let json = match spec {
                        Some(spec) => export_typed_snippet_package(&spec, &package),
                        None => export_snippet_package(&name, &package),
                    }
                    .map_err(|e| e.to_string())?;
                    let mut file = tempfile::NamedTempFile::new_in(
                        path.parent().unwrap_or(std::path::Path::new(".")),
                    )
                    .map_err(|_| "Could not stage the export.".to_string())?;
                    file.write_all(json.as_bytes())
                        .and_then(|_| file.as_file().sync_all())
                        .map_err(|_| "Could not write the export.".to_string())?;
                    file.persist_noclobber(path).map_err(|e| {
                        if e.error.kind() == std::io::ErrorKind::AlreadyExists {
                            "That file already exists. Choose a different filename."
                        } else {
                            "Could not save the export."
                        }
                        .to_string()
                    })?;
                    Ok::<(), String>(())
                })
                .await;
            let _ = app.update(cx, |app, cx| {
                if app.active_vault_id != vault || app.vault_load_generation != generation {
                    return;
                }
                app.desktop.message = Some(match result {
                    Ok(()) => "Snippet package exported.".into(),
                    Err(error) => {
                        tracing::warn!("Snippet package export failed");
                        error
                    }
                });
                cx.notify();
            });
        })
        .detach();
    }
}

struct SnippetCardText {
    name: gpui::StyledText,
    detail: gpui::StyledText,
    tooltip: gpui::SharedString,
}

impl SnippetCardText {
    fn new(name: String, detail: String) -> Self {
        let tooltip = if detail.is_empty() {
            name.clone()
        } else {
            format!("{name}\n{detail}")
        };
        Self {
            name: gpui::StyledText::new(name),
            detail: gpui::StyledText::new(detail),
            tooltip: tooltip.into(),
        }
    }
}

fn snippet_tile(
    id: impl Into<gpui::ElementId>,
    icon: IconName,
    labels: SnippetCardText,
    selected: bool,
) -> gpui::Stateful<gpui::Div> {
    div()
        .id(id)
        .w(px(260.0))
        .max_w_full()
        .min_w_0()
        .flex_shrink_0()
        .px_3()
        .py_2()
        .rounded_lg()
        .border_1()
        .border_color(rgb(if selected {
            MacTheme::ACCENT_BLUE
        } else {
            MacTheme::BORDER
        }))
        .bg(rgb(if selected {
            MacTheme::SURFACE_ACTIVE
        } else {
            MacTheme::SURFACE
        }))
        .flex()
        .items_center()
        .gap_3()
        .cursor_pointer()
        .group("snippet-card")
        .hover(|s| s.bg(rgb(MacTheme::SURFACE_HOVER)))
        .tooltip(move |_, cx| cx.new(|_| AppTooltip(labels.tooltip.clone())).into())
        .child(
            div()
                .size(px(34.0))
                .flex_shrink_0()
                .flex()
                .items_center()
                .justify_center()
                .child(
                    Icon::new(icon)
                        .size(30.0)
                        .active(selected)
                        .parent_group("snippet-card"),
                ),
        )
        .child(
            div()
                .flex_1()
                .min_w_0()
                .flex()
                .flex_col()
                .gap_0p5()
                .child(
                    div()
                        .w_full()
                        .min_w_0()
                        .text_sm()
                        .font_weight(FontWeight::SEMIBOLD)
                        .text_color(rgb(MacTheme::TEXT_PRIMARY))
                        // GPUI can cache a zero-width ellipsis during flex measurement.
                        // Shape the full text and clip against the final label bounds instead.
                        .overflow_hidden()
                        .whitespace_nowrap()
                        .child(labels.name),
                )
                .child(
                    div()
                        .w_full()
                        .min_w_0()
                        .text_xs()
                        .text_color(rgb(MacTheme::TEXT_SECONDARY))
                        .overflow_hidden()
                        .whitespace_nowrap()
                        .child(labels.detail),
                ),
        )
}

#[cfg(feature = "monitoring-acceptance")]
pub(crate) fn verify_snippet_card_labels(cx: &mut gpui::App) {
    use gpui::{size, Bounds, TextLayout, WindowBounds, WindowOptions};

    const FIXTURES: [(IconName, &str, &str); 2] = [
        (IconName::SnippetPackage, "CMD starter", "3 snippets"),
        (
            IconName::Snippets,
            "CMD: Windows version",
            "Print the Windows version.",
        ),
    ];

    struct Fixture {
        width: f32,
        measured: Vec<(TextLayout, usize)>,
    }

    impl Render for Fixture {
        fn render(&mut self, _: &mut Window, _: &mut Context<Self>) -> impl IntoElement {
            self.measured.clear();
            div().w(px(self.width)).child(
                super::public_inventory::inventory_grid().children(
                    FIXTURES
                        .into_iter()
                        .enumerate()
                        .map(|(idx, (icon, title, detail))| {
                            let labels = SnippetCardText::new(title.into(), detail.into());
                            self.measured
                                .push((labels.name.layout().clone(), title.len()));
                            self.measured
                                .push((labels.detail.layout().clone(), detail.len()));
                            snippet_tile(("snippet-card-fixture", idx), icon, labels, idx == 1)
                        }),
                ),
            )
        }
    }

    for width in [230., 850.] {
        let handle = cx
            .open_window(
                WindowOptions {
                    window_bounds: Some(WindowBounds::Windowed(Bounds::centered(
                        None,
                        size(px(width + 24.), px(240.)),
                        cx,
                    ))),
                    ..Default::default()
                },
                |_, cx| {
                    cx.new(|_| Fixture {
                        width,
                        measured: Vec::new(),
                    })
                },
            )
            .unwrap();
        cx.update_window(handle.into(), |_, window, cx| window.draw(cx).clear())
            .unwrap();
        handle
            .update(cx, |fixture, window, _| {
                assert_eq!(fixture.measured.len(), 4);
                for (layout, len) in &fixture.measured {
                    let first = layout
                        .position_for_index(0)
                        .expect("first card label glyph");
                    let last = layout
                        .position_for_index(len - 1)
                        .expect("last card label glyph, not only an ellipsis");
                    assert!(last.x > first.x && last.x < layout.bounds().right());
                    assert_eq!(first.y, last.y);
                }
                window.remove_window();
            })
            .unwrap();
    }

    for (icon, _, _) in FIXTURES {
        for hovered in [false, true] {
            for size in [32, 48, 64, 128, 256] {
                assert!(
                    crate::embedded_icons::get_embedded_icon(icon.as_str(), hovered, size)
                        .is_some_and(|bytes| bytes.starts_with(b"\x89PNG\r\n\x1a\n"))
                );
            }
        }
    }
    println!("SNIPPET_CARD_LABELS_VISIBLE_AND_ICONS_BUNDLED");
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn legacy_starter_groups_stay_visible_alongside_named_packages() {
        let mut tags = vec!["Starter".to_owned(), "Bash".to_owned()];
        assert_eq!(
            snippet_package_groups(&tags)
                .into_iter()
                .collect::<Vec<_>>(),
            ["Bash", "Starter"],
        );
        shellumi_core::snippet::assign_snippet_package(&mut tags, Some("Bash")).unwrap();
        assert_eq!(
            snippet_package_groups(&tags)
                .into_iter()
                .collect::<Vec<_>>(),
            ["Bash"],
            "a named package supersedes projections from ordinary tags"
        );
        shellumi_core::snippet::assign_snippet_package(&mut tags, Some("My package")).unwrap();
        assert_eq!(
            snippet_package_groups(&tags)
                .into_iter()
                .collect::<Vec<_>>(),
            ["My package"],
        );
        assert_eq!(visible_snippet_tags(&tags), ["Starter", "Bash"]);
    }
}
