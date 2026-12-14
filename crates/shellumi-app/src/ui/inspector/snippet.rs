#![allow(dead_code)]
//! Snippet inspector rendering and actions for View, Edit, and Create modes.

use crate::theme::{
    accent_blue, caption, danger, rgb, subheader, surface, text_primary, text_secondary, MacTheme,
};
use crate::ui::components::button::{AppButton, ButtonVariant};
use crate::ui::components::form::{error_notice, simple_field, simple_section};
use crate::ui::components::inspector_shell::InspectorShell;
use crate::ui::inspector::coordinator::{InspectorMode, InspectorTarget};
use crate::ui::layout;
use crate::{SavedSnippet, Shellumi, SnippetFormState, TextInput};
use gpui::{
    div, prelude::*, px, Context, Div, Focusable, FontWeight, IntoElement, ParentElement, Stateful,
    Styled, Window,
};
use shellumi_storage::HostStore;
use shellumi_ui::components::action_icon::ActionIcon;

impl Shellumi {
    /// Render the unified Snippet Inspector for viewing, running, or editing a snippet.
    pub(crate) fn render_snippet_inspector(
        &mut self,
        snippet_id: Option<i64>,
        mode: InspectorMode,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) -> Div {
        match mode {
            InspectorMode::View => self.render_snippet_view_inspector(snippet_id, cx),
            InspectorMode::Edit | InspectorMode::Create => {
                self.bind_snippet_package_focus(window, cx);
                self.render_snippet_edit_inspector(snippet_id, mode == InspectorMode::Create, cx)
            }
        }
    }

    /// Render snippet inspector in View mode.
    fn render_snippet_view_inspector(
        &mut self,
        snippet_id: Option<i64>,
        cx: &mut Context<Self>,
    ) -> Div {
        let snippet = snippet_id.and_then(|id| self.snippets.iter().find(|s| s.id == id));

        let Some(snippet) = snippet else {
            return InspectorShell::new(
                div().p_3().child("Snippet not found"),
                div()
                    .p_3()
                    .child("The selected snippet does not exist or was deleted."),
                None::<Div>,
                self.active_inspector_width(),
            );
        };

        let id_val = snippet.id;
        let s_name = snippet.name.clone();
        let s_cmd = snippet.command.clone();
        let s_desc = snippet.description.clone().unwrap_or_else(|| "—".into());
        let tags = shellumi_core::snippet::visible_snippet_tags(&snippet.tags);
        let tags_str = if tags.is_empty() {
            "—".into()
        } else {
            tags.join(", ")
        };
        let package = shellumi_core::snippet::snippet_package_name(&snippet.tags)
            .unwrap_or_else(|| "—".into());

        let badge = div()
            .px_2()
            .py_0p5()
            .rounded_md()
            .bg(rgb(MacTheme::SURFACE_ACTIVE))
            .text_xs()
            .font_weight(FontWeight::SEMIBOLD)
            .text_color(rgb(MacTheme::SUCCESS))
            .child("Snippet");

        let edit_btn = AppButton::with_icon(
            "inspector-edit-snippet-btn",
            "Edit",
            ButtonVariant::Secondary,
            ActionIcon::Edit,
        )
        .on_click(cx.listener(move |app, _, _, cx| {
            app.open_snippet_inspector_mode(Some(id_val), InspectorMode::Edit, cx);
        }));

        let close_btn = InspectorShell::close_button(
            "close-snippet-inspector-btn",
            false,
            |app, _, _, cx| {
                app.inspector_close(cx);
            },
            cx,
        );

        let header = InspectorShell::header(
            s_name.clone(),
            Some(format!("{} variables", snippet.variables.len())),
            Some(badge.into_any_element()),
            None,
            Some(close_btn),
        );

        let mut body = div().flex().flex_col().gap_3();

        let run = AppButton::with_icon(
            "snippet-view-run-btn",
            "Review and run…",
            ButtonVariant::Primary,
            ActionIcon::Play,
        )
        .on_click(cx.listener(move |app, _, _, cx| {
            if let Some(snippet) = app.snippets.iter().find(|s| s.id == id_val).cloned() {
                app.open_snippet_modal(&snippet, true, cx);
            }
        }));
        let delete = InspectorShell::trash("snippet-view-delete-btn", "Delete").on_click({
            let name_for_del = s_name.clone();
            cx.listener(move |app, _, _, cx| {
                app.delete_confirm =
                    Some(crate::DeleteTarget::Snippet(id_val, name_for_del.clone()));
                cx.notify();
            })
        });
        // Command script card
        let cmd_card = div()
            .p_3()
            .rounded_md()
            .bg(rgb(MacTheme::CODE_BG))
            .border_1()
            .border_color(rgb(MacTheme::BORDER))
            .text_xs()
            .font_family(crate::MONOSPACE_FONT)
            .text_color(rgb(MacTheme::ACCENT_BLUE))
            .child(s_cmd);
        body = body.child(simple_section("Command / Script", cmd_card));

        // Metadata section
        let mut meta_items = div().flex().flex_col().gap_1();
        meta_items = meta_items
            .child(self.render_detail_row("Description", s_desc))
            .child(self.render_detail_row("Package", package))
            .child(self.render_detail_row("Tags", tags_str));
        body = body.child(simple_section("Properties", meta_items));
        body = body.child(self.render_snippet_targets(snippet, cx));

        InspectorShell::new(
            header,
            body,
            Some(InspectorShell::footer_actions(
                [edit_btn.into_any_element(), run.into_any_element()],
                Some(delete.into_any_element()),
            )),
            self.active_inspector_width(),
        )
    }

    fn bind_snippet_package_focus(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        let Some(form) = self.snippet_form.as_mut() else {
            return;
        };
        if form.package_picker_subscriptions.is_some() {
            return;
        }
        let entity = form.package_search.entity_id();
        let focus = form.package_search.focus_handle(cx);
        let blur = cx.on_blur(&focus, window, move |app, _, cx| {
            if let Some(form) = app
                .snippet_form
                .as_mut()
                .filter(|f| f.package_search.entity_id() == entity)
            {
                form.package_picker_open = false;
                form.package_highlight = None;
                cx.notify();
            }
        });
        let search_subscription = cx.observe(&form.package_search, move |app, _, cx| {
            if let Some(form) = app
                .snippet_form
                .as_mut()
                .filter(|f| f.package_search.entity_id() == entity && f.package_picker_open)
            {
                form.package_highlight = None;
                cx.notify();
            }
        });
        form.package_picker_subscriptions = Some((blur, search_subscription));
    }

    fn render_snippet_package_picker(
        &self,
        form: &SnippetFormState,
        cx: &mut Context<Self>,
    ) -> Div {
        use shellumi_ui::components::form::{combo_box, combo_box_option, combo_box_trigger};

        let input = form.package_search.clone();
        let id = input.entity_id();
        let selected = form.package.read(cx).value().to_owned();
        let query = input.read(cx).value().trim().to_owned();
        let expanded = form.package_picker_open && !form.saving;
        let toggle = move |app: &mut Self, window: &mut Window, cx: &mut Context<Self>| {
            if let Some(form) = app
                .snippet_form
                .as_mut()
                .filter(|f| f.package_search.entity_id() == id && !f.saving)
            {
                form.package_picker_open = !expanded;
                form.package_highlight = None;
                if form.package_picker_open {
                    form.package_search
                        .update(cx, |input, cx| input.set_value("", cx));
                    form.package_search.focus_handle(cx).focus(window);
                }
                cx.notify();
            }
        };
        let trigger = combo_box_trigger("snippet-package-picker", selected.clone(), expanded)
            .track_focus(&form.package_trigger_focus)
            .tab_index(0)
            .on_click(cx.listener(move |app, _, window, cx| toggle(app, window, cx)))
            .on_key_down(
                cx.listener(move |app, event: &gpui::KeyDownEvent, window, cx| {
                    if matches!(event.keystroke.key.as_str(), "enter" | "space" | "down")
                        && !event.keystroke.modifiers.modified()
                    {
                        toggle(app, window, cx);
                        cx.stop_propagation();
                    }
                }),
            );
        let select =
            move |app: &mut Self, name: &str, window: &mut Window, cx: &mut Context<Self>| {
                if let Some(form) = app
                    .snippet_form
                    .as_mut()
                    .filter(|f| f.package_search.entity_id() == id && !f.saving)
                {
                    form.package_picker_open = false;
                    form.package_highlight = None;
                    if form.package.read(cx).value() != name {
                        form.package
                            .update(cx, |field, cx| field.set_value(name, cx));
                    }
                    form.package_trigger_focus.focus(window);
                    cx.notify();
                }
            };
        let menu = expanded.then(|| {
            let options = snippet_package_choices(&self.snippet_package_specs, &query);
            let keyboard_options = options.clone();
            let mut menu = div()
                .id("snippet-package-options")
                .on_mouse_down_out(cx.listener(move |app, _, _, cx| {
                    if let Some(form) = app
                        .snippet_form
                        .as_mut()
                        .filter(|f| f.package_search.entity_id() == id)
                    {
                        form.package_picker_open = false;
                        cx.notify();
                    }
                }))
                .on_key_down(
                    cx.listener(move |app, event: &gpui::KeyDownEvent, window, cx| {
                        let Some(form) = app
                            .snippet_form
                            .as_mut()
                            .filter(|f| f.package_search.entity_id() == id && !f.saving)
                        else {
                            return;
                        };
                        if event.keystroke.modifiers.modified() {
                            return;
                        }
                        let count = keyboard_options.len();
                        let key = event.keystroke.key.as_str();
                        if matches!(key, "down" | "up" | "enter")
                            && form.package_search.read(cx).value().trim() != query
                        {
                            form.package_highlight = None;
                            cx.stop_propagation();
                            cx.notify();
                            return;
                        }
                        match key {
                            "down" if count > 0 => {
                                form.package_highlight = Some(
                                    form.package_highlight.map_or(0, |i| (i + 1).min(count - 1)),
                                );
                            }
                            "up" if count > 0 => {
                                form.package_highlight = Some(
                                    form.package_highlight
                                        .map_or(count - 1, |i| i.saturating_sub(1)),
                                );
                            }
                            "enter" => {
                                if let Some(name) = form
                                    .package_highlight
                                    .and_then(|i| keyboard_options.get(i))
                                    .or_else(|| (count == 1).then(|| &keyboard_options[0]))
                                {
                                    select(app, name, window, cx);
                                }
                            }
                            "escape" => {
                                form.package_picker_open = false;
                                form.package_highlight = None;
                                form.package_trigger_focus.focus(window);
                            }
                            "tab" => return,
                            _ => {
                                form.package_highlight = None;
                                cx.notify();
                                return;
                            }
                        }
                        cx.stop_propagation();
                        cx.notify();
                    }),
                )
                .child(input);
            if options.is_empty() {
                return menu.child(caption("No saved packages match."));
            }
            for (index, name) in options.into_iter().enumerate() {
                let active = form
                    .package_highlight
                    .map_or(name == selected, |i| i == index);
                menu = menu.child(
                    combo_box_option(("snippet-package-choice", index), name.clone(), active)
                        .on_click(
                            cx.listener(move |app, _, window, cx| select(app, &name, window, cx)),
                        ),
                );
            }
            menu
        });
        simple_field(
            "Package",
            combo_box(
                trigger,
                menu,
                (self.active_inspector_width().unwrap_or(400.0) - 32.0).max(240.0),
            ),
        )
    }

    /// Render snippet inspector in Edit or Create mode.
    fn render_snippet_edit_inspector(
        &mut self,
        _snippet_id: Option<i64>,
        is_create: bool,
        cx: &mut Context<Self>,
    ) -> Div {
        let Some(form) = &self.snippet_form else {
            return InspectorShell::new(
                div().p_3().child("Form not initialized"),
                div().p_3().child("Snippet draft is missing."),
                None::<Div>,
                self.active_inspector_width(),
            );
        };

        let title = if is_create {
            "New Snippet"
        } else {
            "Edit Snippet"
        };

        let back_btn = InspectorShell::close_button(
            "close-snippet-edit-inspector-btn",
            true,
            |app, _, _, cx| {
                app.inspector_back(cx);
            },
            cx,
        );

        let header = InspectorShell::header(
            title,
            Some("Configure reusable terminal script and parameters"),
            None,
            None,
            Some(back_btn),
        );

        let mut form_body = div().flex().flex_col().gap_3();
        form_body = form_body
            .child(crate::ui::components::form::required_field(
                "Snippet Title",
                form.name.clone(),
            ))
            .child(simple_field(
                "Description (optional)",
                form.description.clone(),
            ))
            .child(crate::ui::components::form::required_field(
                "Command Script (e.g. docker ps)",
                form.command.clone(),
            ))
            .child(self.render_snippet_package_picker(form, cx))
            .child(caption(
                "Use a saved package, or General for commands without terminal restrictions.",
            ))
            .child(simple_field(
                "Tags (comma-separated, e.g. docker, ops)",
                form.tags.clone(),
            ));

        let mut footer = InspectorShell::footer_surface().flex().flex_col().gap_2();

        if let Some(ref err) = form.error {
            footer = footer.child(error_notice(err.clone()));
        }

        let is_saving = form.saving;
        let buttons_row = div()
            .flex()
            .items_center()
            .justify_end()
            .gap_2()
            .child(
                AppButton::with_icon(
                    "snippet-inspector-cancel-btn",
                    "Cancel",
                    ButtonVariant::Ghost,
                    ActionIcon::Close,
                )
                .on_click(cx.listener(|app, _, _, cx| {
                    if !app.snippet_form.as_ref().is_some_and(|f| f.saving) {
                        app.inspector_back(cx);
                    }
                })),
            )
            .child(if is_saving {
                AppButton::with_icon(
                    "snippet-inspector-save-btn",
                    "Saving…",
                    ButtonVariant::Secondary,
                    ActionIcon::Save,
                )
            } else {
                AppButton::with_icon(
                    "snippet-inspector-save-btn",
                    if is_create { "Create" } else { "Save" },
                    ButtonVariant::Primary,
                    ActionIcon::Save,
                )
                .on_click(cx.listener(|app, _, _, cx| {
                    app.save_snippet_inspector(cx);
                }))
            });

        footer = footer.child(buttons_row);

        InspectorShell::new(
            header,
            form_body,
            Some(footer),
            self.active_inspector_width(),
        )
    }

    /// Open snippet inspector in a specific mode.
    pub(crate) fn open_snippet_inspector_mode(
        &mut self,
        snippet_id: Option<i64>,
        mode: InspectorMode,
        cx: &mut Context<Self>,
    ) {
        let vault_id = self.active_vault_id.clone();
        let target = InspectorTarget::Snippet(snippet_id);
        let opened = self
            .inspector_coordinator
            .open(vault_id, target, mode, None);
        if opened && mode == InspectorMode::View {
            if let Some(id) = snippet_id {
                self.load_snippet_target_preferences(id, cx);
            }
        }
        if opened && (mode == InspectorMode::Edit || mode == InspectorMode::Create) {
            let existing = snippet_id.and_then(|id| self.snippets.iter().find(|s| s.id == id));
            let name_val = existing.map(|s| s.name.as_str()).unwrap_or("");
            let desc_val = existing
                .and_then(|s| s.description.as_deref())
                .unwrap_or("");
            let cmd_val = existing.map(|s| s.command.as_str()).unwrap_or("");
            let tags_val = existing
                .map(|s| shellumi_core::snippet::visible_snippet_tags(&s.tags).join(", "))
                .unwrap_or_default();
            let package_val = existing
                .and_then(|s| shellumi_core::snippet::snippet_package_name(&s.tags))
                .or_else(|| {
                    self.desktop
                        .snippet_package
                        .as_ref()
                        .filter(|name| {
                            mode == InspectorMode::Create
                                && self
                                    .snippet_package_specs
                                    .iter()
                                    .any(|spec| spec.name == **name)
                        })
                        .cloned()
                })
                .unwrap_or_else(|| "General".into());

            let name = cx.new(|cx| TextInput::new(cx, name_val, "Snippet title"));
            let description = cx.new(|cx| TextInput::new(cx, desc_val, "Description (optional)"));
            let command =
                cx.new(|cx| TextInput::new(cx, cmd_val, "Command script (e.g. docker ps)"));
            let tags = cx.new(|cx| TextInput::new(cx, &tags_val, "Tags (comma-separated)"));

            let package = cx.new(|cx| TextInput::new(cx, &package_val, "Package name"));
            self.observe_inspector_inputs([&name, &description, &command, &tags, &package], cx);

            self.snippet_form = Some(SnippetFormState {
                id: snippet_id,
                name,
                description,
                command,
                tags,
                package,
                package_picker_open: false,
                package_highlight: None,
                package_search: cx.new(|cx| TextInput::new(cx, "", "Filter packages…")),
                package_trigger_focus: cx.focus_handle().tab_stop(true),
                package_picker_subscriptions: None,
                error: None,
                saving: false,
            });
        }
        cx.notify();
    }

    /// Save snippet form asynchronously.
    pub(crate) fn save_snippet_inspector(&mut self, cx: &mut Context<Self>) {
        let Some(gen) = self.inspector_coordinator.start_save() else {
            return;
        };

        let personal_vault = !self.is_active_vault_remote();
        let Some(form) = &mut self.snippet_form else {
            return;
        };
        if form.saving {
            return;
        }

        let active_vid = self.active_vault_id.clone();
        let name = form.name.read(cx).value().trim().to_string();
        let desc = form.description.read(cx).value().trim().to_string();
        let command = form.command.read(cx).value().trim().to_string();
        let tags: Vec<String> = form
            .tags
            .read(cx)
            .value()
            .split(',')
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())
            .collect();
        let id = form.id;
        let package = form.package.read(cx).value().trim().to_string();
        let package = if package.is_empty() {
            "General".to_string()
        } else {
            package
        };
        let package_spec = self
            .snippet_package_specs
            .iter()
            .find(|record| record.name == package)
            .cloned();

        if name.is_empty() || command.is_empty() {
            form.error = Some("Snippet title and command are required.".into());
            self.inspector_coordinator.fail_save(
                &active_vid,
                gen,
                "Snippet title and command are required.".into(),
            );
            cx.notify();
            return;
        }

        let snippet_res = shellumi_core::Snippet::new(
            name.clone(),
            command,
            if desc.is_empty() { None } else { Some(desc) },
            &shellumi_core::snippet::visible_snippet_tags(&tags),
        )
        .and_then(|mut snippet| {
            shellumi_core::snippet::assign_snippet_package(
                &mut snippet.tags,
                Some(package.as_str()),
            )?;
            Ok(snippet)
        });

        let snippet = match snippet_res {
            Ok(s) => s,
            Err(e) => {
                if let Some(f) = &mut self.snippet_form {
                    f.error = Some(e.to_string());
                    self.inspector_coordinator
                        .fail_save(&active_vid, gen, e.to_string());
                    cx.notify();
                }
                return;
            }
        };

        if package_spec.is_none()
            && package != "General"
            && !self.snippets.iter().any(|existing| {
                Some(existing.id) == id
                    && shellumi_core::snippet::snippet_package_name(&existing.tags).as_deref()
                        == Some(package.as_str())
            })
        {
            let error =
                "Create that package from the Snippets toolbar first, or use General.".to_string();
            form.error = Some(error.clone());
            self.inspector_coordinator
                .fail_save(&active_vid, gen, error);
            cx.notify();
            return;
        }
        form.saving = true;
        form.error = None;
        let Some(db_path) = self.active_vault_db_path() else {
            return;
        };
        let active_vault_id = self.active_vault_id.clone();
        let active_vault_id_task = active_vault_id.clone();
        let vault_key = self.active_vault_key();
        cx.notify();

        let task = cx.background_executor().spawn(async move {
            let runtime = tokio::runtime::Builder::new_current_thread()
                .build()
                .map_err(|e| e.to_string())?;
            runtime.block_on(async {
                let mut store = HostStore::open_with_key(&db_path, vault_key.as_ref())
                    .await
                    .map_err(|e| e.to_string())?;
                if let Ok(vid) = shellumi_core::VaultId::new(&active_vault_id_task) {
                    store.set_vault_id(vid);
                }
                let created_package =
                    if personal_vault && package == "General" && package_spec.is_none() {
                        let package = shellumi_core::snippet::SnippetPackageRecord {
                            name: package,
                            compatibility: Default::default(),
                        };
                        store
                            .save_snippet_package(&package)
                            .await
                            .map_err(|err| err.to_string())?;
                        Some(package)
                    } else {
                        None
                    };
                let saved_id = match id {
                    Some(existing_id) => {
                        store
                            .update_snippet(existing_id, &snippet)
                            .await
                            .map_err(|e| e.to_string())?;
                        existing_id
                    }
                    None => store
                        .add_snippet(&snippet)
                        .await
                        .map_err(|e| e.to_string())?,
                };
                Ok::<_, String>((saved_id, created_package))
            })
        });

        cx.spawn(async move |app, cx| {
            let res = task.await;
            let _ = app.update(cx, |app, cx| {
                if let Some(ref mut f) = app.snippet_form {
                    f.saving = false;
                }
                match res {
                    Ok((saved_id, created_package)) => {
                        let target = InspectorTarget::Snippet(Some(saved_id));
                        let ok =
                            app.inspector_coordinator
                                .complete_save(&active_vault_id, gen, target);
                        if !ok {
                            tracing::warn!(
                                originating_vault = %active_vault_id,
                                current_vault = %app.active_vault_id,
                                gen = gen,
                                "Discarded stale save completion for snippet"
                            );
                            return;
                        }

                        if let Some(package) = created_package {
                            if !app
                                .snippet_package_specs
                                .iter()
                                .any(|record| record.name == package.name)
                            {
                                app.snippet_package_specs.push(package);
                            }
                        }
                        app.snippet_form = None;
                        app.load_hosts(cx);
                        app.desktop.message =
                            Some(format!("Snippet '{}' saved successfully", name));

                        if let Some(req) = app.inspector_coordinator.take_pending_guard() {
                            app.apply_navigation_request(req, None, cx);
                        } else {
                            app.open_snippet_inspector_mode(
                                Some(saved_id),
                                crate::ui::inspector::InspectorMode::View,
                                cx,
                            );
                        }
                    }
                    Err(err) => {
                        if let Some(ref mut f) = app.snippet_form {
                            f.error = Some(err.clone());
                        }
                        app.inspector_coordinator
                            .fail_save(&active_vault_id, gen, err);
                    }
                }
                cx.notify();
            });
        })
        .detach();
    }

    /// Delete snippet asynchronously.
    pub(crate) fn delete_snippet_inspector(&mut self, id: i64, cx: &mut Context<Self>) {
        let Some(db_path) = self.active_vault_db_path() else {
            return;
        };
        let active_vault_id = self.active_vault_id.clone();
        let active_vault_id_task = active_vault_id.clone();
        let vault_key = self.active_vault_key();
        let task = cx.background_executor().spawn(async move {
            let runtime = tokio::runtime::Builder::new_current_thread()
                .build()
                .map_err(|e| e.to_string())?;
            runtime.block_on(async {
                let mut store = HostStore::open_with_key(&db_path, vault_key.as_ref())
                    .await
                    .map_err(|e| e.to_string())?;
                if let Ok(vid) = shellumi_core::VaultId::new(&active_vault_id_task) {
                    store.set_vault_id(vid);
                }
                let deleted = store.delete_snippet(id).await.map_err(|e| e.to_string())?;
                if !deleted {
                    return Err(format!("Snippet with ID {id} not found"));
                }
                Ok::<(), String>(())
            })
        });

        cx.spawn(async move |app, cx| {
            let res = task.await;
            let _ = app.update(cx, |app, cx| {
                match res {
                    Ok(()) => {
                        if app.active_vault_id == active_vault_id {
                            app.load_hosts(cx);
                            app.inspector_close(cx);
                            app.desktop.message = Some("Snippet deleted successfully".into());
                        }
                    }
                    Err(e) => {
                        app.desktop.message = Some(format!("Failed to delete snippet: {e}"));
                    }
                }
                cx.notify();
            });
        })
        .detach();
    }
}

fn snippet_package_choices(
    packages: &[shellumi_core::snippet::SnippetPackageRecord],
    query: &str,
) -> Vec<String> {
    let mut choices = vec!["General".to_owned()];
    choices.extend(
        packages
            .iter()
            .filter(|package| package.name != "General")
            .map(|package| package.name.clone()),
    );
    let query = query.trim().to_lowercase();
    let mut matches = choices
        .into_iter()
        .filter_map(|name| {
            let key = name.to_lowercase();
            key.contains(&query).then(|| {
                let rank = if key == query || (query.is_empty() && name == "General") {
                    0
                } else if key.starts_with(&query) {
                    1
                } else {
                    2
                };
                (rank, key, name)
            })
        })
        .collect::<Vec<_>>();
    matches.sort_unstable();
    matches
        .into_iter()
        .take(5)
        .map(|(_, _, name)| name)
        .collect()
}

#[cfg(test)]
mod package_picker_tests {
    use super::snippet_package_choices;
    use shellumi_core::snippet::SnippetPackageRecord;

    #[test]
    fn searchable_picker_prioritizes_prefix_and_never_invents_packages() {
        let packages =
            ["Ops Linux", "linux/zsh", "General", "Windows"].map(|name| SnippetPackageRecord {
                name: name.into(),
                compatibility: Default::default(),
            });
        assert_eq!(
            snippet_package_choices(&packages, ""),
            ["General", "linux/zsh", "Ops Linux", "Windows"]
        );
        assert_eq!(
            snippet_package_choices(&packages, " LInu "),
            ["linux/zsh", "Ops Linux"]
        );
        assert_eq!(snippet_package_choices(&packages, "General")[0], "General");
        assert!(snippet_package_choices(&packages, "does not exist").is_empty());
    }
}
