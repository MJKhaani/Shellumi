#![allow(dead_code)]
//! Workspace inspector rendering and actions for View, Edit, and Create modes.

use crate::theme::{
    accent_blue, caption, danger, rgb, subheader, surface, text_primary, text_secondary, MacTheme,
};
use crate::ui::components::button::{AppButton, ButtonVariant};
use crate::ui::components::form::{error_notice, simple_field, simple_section};
use crate::ui::components::inspector_shell::InspectorShell;
use crate::ui::inspector::coordinator::{InspectorMode, InspectorTarget};
use crate::ui::layout::{self, InspectorPresentation};
use crate::{HostState, SavedWorkspace, Shellumi, TextInput, WorkspaceFormState};
use gpui::{
    div, prelude::*, px, Context, Div, Focusable, FontWeight, IntoElement, ParentElement, Stateful,
    Styled, Window,
};
use shellumi_core::workspace::WorkspaceSplitTree;
use shellumi_core::{WorkspaceLayout, WorkspaceSession, WorkspaceSessionKind};
use shellumi_storage::HostStore;
use shellumi_ui::components::action_icon::ActionIcon;

impl Shellumi {
    /// Render the unified Workspace Inspector for viewing or editing multi-session workspaces.
    pub(crate) fn render_workspace_inspector(
        &mut self,
        workspace_id: Option<i64>,
        mode: InspectorMode,
        cx: &mut Context<Self>,
    ) -> Div {
        match mode {
            InspectorMode::View => self.render_workspace_view_inspector(workspace_id, cx),
            InspectorMode::Edit | InspectorMode::Create => self.render_workspace_edit_inspector(
                workspace_id,
                mode == InspectorMode::Create,
                cx,
            ),
        }
    }

    /// Render workspace inspector in View mode.
    fn render_workspace_view_inspector(
        &mut self,
        workspace_id: Option<i64>,
        cx: &mut Context<Self>,
    ) -> Div {
        let ws = workspace_id.and_then(|id| self.desktop_workspaces().find(|w| w.id == id));

        let Some(ws) = ws else {
            return InspectorShell::new(
                div().p_3().child("Workspace not found"),
                div()
                    .p_3()
                    .child("The selected workspace layout does not exist or was deleted."),
                None::<Div>,
                self.active_inspector_width(),
            );
        };

        let id_val = ws.id;
        let ws_name = ws.name.clone();
        let session_count = ws.sessions.len();
        let layout_str = WorkspaceSplitTree::label(&ws.layout).to_owned();
        let desc_str = ws.description.clone().unwrap_or_else(|| "—".into());

        let badge = div()
            .px_2()
            .py_0p5()
            .rounded_md()
            .bg(rgb(MacTheme::SURFACE_ACTIVE))
            .text_xs()
            .font_weight(FontWeight::SEMIBOLD)
            .text_color(text_primary())
            .child("Workspace");

        let close_btn = InspectorShell::close_button(
            "close-workspace-inspector-btn",
            false,
            |app, _, _, cx| {
                app.inspector_close(cx);
            },
            cx,
        );
        let header = InspectorShell::header(
            ws_name.clone(),
            Some(format!(
                "{} sessions (Layout: {})",
                session_count, layout_str
            )),
            Some(badge.into_any_element()),
            None,
            Some(close_btn),
        );

        let mut body = div().flex().flex_col().gap_3();

        // Action buttons
        let delete_name = ws_name.clone();
        let actions_row = div()
            .flex()
            .flex_wrap()
            .gap_2()
            .child(
                AppButton::with_icon(
                    "workspace-view-launch-btn",
                    "Launch Workspace",
                    ButtonVariant::Primary,
                    ActionIcon::Play,
                )
                .on_click(cx.listener(move |app, _, window, cx| {
                    app.load_workspace(id_val, window, cx);
                })),
            )
            .child(
                AppButton::with_icon(
                    "workspace-view-edit-btn",
                    "Edit Layout",
                    ButtonVariant::Secondary,
                    ActionIcon::Edit,
                )
                .on_click(cx.listener(move |app, _, _, cx| {
                    app.open_workspace_inspector_mode(Some(id_val), InspectorMode::Edit, cx);
                })),
            );
        let delete = InspectorShell::trash("workspace-view-delete-btn", "Delete").on_click(
            cx.listener(move |app, _, _, cx| {
                app.delete_confirm =
                    Some(crate::DeleteTarget::Workspace(id_val, delete_name.clone()));
                cx.notify();
            }),
        );

        // Details
        let mut details_items = div().flex().flex_col().gap_1();
        details_items = details_items
            .child(self.render_detail_row("Workspace Name", ws_name))
            .child(self.render_detail_row("Layout Type", layout_str))
            .child(self.render_detail_row("Description", desc_str));
        body = body.child(simple_section("Workspace Properties", details_items));
        let mut members = div().flex().flex_col().gap_1();
        for session in &ws.sessions {
            members = members.child(self.render_detail_row(
                &format!("Pane {}", session.pane_index + 1),
                session.name.clone(),
            ));
        }
        body = body.child(simple_section("Terminal sessions", members));

        InspectorShell::new(
            header,
            body,
            Some(InspectorShell::footer(
                actions_row,
                None::<Div>,
                Some(delete.into_any_element()),
            )),
            self.active_inspector_width(),
        )
    }

    /// Render workspace inspector in Edit or Create mode.
    fn render_workspace_edit_inspector(
        &mut self,
        _workspace_id: Option<i64>,
        is_create: bool,
        cx: &mut Context<Self>,
    ) -> Div {
        let title = if is_create {
            "New Workspace"
        } else {
            "Edit Workspace"
        };

        let close_btn = InspectorShell::close_button(
            "close-workspace-edit-inspector-btn",
            true,
            |app, _, _, cx| {
                app.inspector_back(cx);
            },
            cx,
        );
        let header = InspectorShell::header(
            title,
            Some("Configure multi-session grid and pane presets"),
            None,
            None,
            Some(close_btn),
        );

        let Some(form) = &self.workspace_form else {
            return InspectorShell::new(
                header,
                div().p_3().child("Form not initialized"),
                None::<Div>,
                self.active_inspector_width(),
            );
        };

        let mut body = div().flex().flex_col().gap_3().p_1();

        if let Some(err) = &form.error {
            body = body.child(error_notice(err));
        }

        // Name input
        let name_input = form.name.clone();
        body = body.child(crate::ui::components::form::required_field(
            "Workspace Name",
            name_input,
        ));

        // A live capture is a snapshot, not a new layout template.
        let current_layout = form.layout.clone();
        let custom_layout = WorkspaceSplitTree::is_custom(&current_layout);
        let captured = form.capture_from_terminal;
        if captured {
            body = body.child(simple_section(
                "Current terminal layout",
                div().text_sm().child(format!(
                    "{} pane{} · arrangement and split sizes captured automatically",
                    form.sessions.len(),
                    if form.sessions.len() == 1 { "" } else { "s" },
                )),
            ));
        } else {
            if custom_layout {
                body = body.child(simple_section(
                    "Captured split layout",
                    div().text_sm().child("Exact pane arrangement and split ratios are saved. Choose a preset to change membership."),
                ));
            }
            let presets = [
                ("vertical", "Vertical"),
                ("horizontal", "Horizontal"),
                ("grid", "Grid"),
            ];
            let selected = (!custom_layout)
                .then(|| {
                    presets
                        .iter()
                        .find(|(key, _)| {
                            WorkspaceLayout::parse(&current_layout) == WorkspaceLayout::parse(key)
                        })
                        .map(|(key, _)| *key)
                })
                .flatten();
            let layout_selector = super::choices::compact_choices(
                "inspector-workspace-presets",
                presets,
                selected,
                cx,
                |app, value, cx| {
                    if let Some(form) = app
                        .workspace_form
                        .as_mut()
                        .filter(|form| !form.capture_from_terminal)
                    {
                        form.layout = value.into();
                        app.inspector_mark_dirty(cx);
                        cx.notify();
                    }
                },
            );
            body = body.child(crate::ui::components::form::required_field(
                "Layout Preset",
                layout_selector,
            ));
        }

        // Description input
        let desc_input = form.description.clone();
        body = body.child(simple_field("Description (Optional)", desc_input));

        // Edit the actual ordered pane membership, not just workspace metadata.
        let mut sessions = div().flex().flex_col().gap_2();
        for (index, session) in form.sessions.iter().enumerate() {
            if captured {
                sessions = sessions.child(div().text_sm().child(format!(
                    "{}. {}",
                    index + 1,
                    session.name,
                )));
                continue;
            }
            sessions = sessions.child(
                div()
                    .flex()
                    .items_center()
                    .gap_2()
                    .child(div().flex_1().min_w_0().text_sm().truncate().child(format!(
                        "{}. {}",
                        index + 1,
                        session.name
                    )))
                    .child(
                        AppButton::with_icon(
                            ("workspace-broadcast-exclusion", index),
                            if session.excluded_from_broadcast {
                                "Excluded"
                            } else {
                                "Broadcast"
                            },
                            ButtonVariant::Secondary,
                            ActionIcon::Confirm,
                        )
                        .on_click(cx.listener(move |app, _, _, cx| {
                            if let Some(session) = app
                                .workspace_form
                                .as_mut()
                                .and_then(|form| form.sessions.get_mut(index))
                            {
                                session.excluded_from_broadcast = !session.excluded_from_broadcast;
                                app.inspector_mark_dirty(cx);
                            }
                        })),
                    )
                    .child(
                        AppButton::with_icon(
                            ("workspace-remove-pane", index),
                            "Remove",
                            ButtonVariant::Secondary,
                            ActionIcon::Trash,
                        )
                        .on_click(cx.listener(move |app, _, _, cx| {
                            if let Some(form) = &mut app.workspace_form {
                                if !form.capture_from_terminal
                                    && !WorkspaceSplitTree::is_custom(&form.layout)
                                    && index < form.sessions.len()
                                {
                                    form.sessions.remove(index);
                                    app.inspector_mark_dirty(cx);
                                }
                            }
                        })),
                    ),
            );
        }
        if !captured && !custom_layout {
            use crate::ui::components::form::{combo_box_option, combo_box_trigger, inline_picker};
            let trigger = combo_box_trigger(
                "workspace-add-pane-picker",
                "Add terminal pane…",
                form.host_picker_open,
            )
            .on_click(cx.listener(|app, _, window, cx| {
                if let Some(form) = app.workspace_form.as_mut() {
                    form.host_picker_open = !form.host_picker_open;
                    if form.host_picker_open {
                        form.host_search
                            .update(cx, |field, cx| field.set_value("", cx));
                        let focus = form.host_search.focus_handle(cx);
                        window.defer(cx, move |window, _| focus.focus(window));
                    }
                    cx.notify();
                }
            }));
            let trigger = div()
                .id("workspace-add-pane-field")
                .flex()
                .flex_col()
                .gap_1()
                .on_key_down(cx.listener(|app, event: &gpui::KeyDownEvent, _, cx| {
                    if event.keystroke.key == "escape" {
                        if let Some(form) = app
                            .workspace_form
                            .as_mut()
                            .filter(|form| form.host_picker_open)
                        {
                            form.host_picker_open = false;
                            cx.stop_propagation();
                            cx.notify();
                        }
                    }
                }))
                .child(trigger)
                .when(form.host_picker_open, |field| {
                    field.child(form.host_search.clone())
                });
            let menu = form.host_picker_open.then(|| {
                let query = form.host_search.read(cx).value().trim().to_lowercase();
                let mut list = div().id("workspace-add-pane-options");
                let mut shown = 0usize;
                if "local shell".contains(&query) {
                    list = list.child(
                        combo_box_option("workspace-add-local", "Local shell", false).on_click(
                            cx.listener(|app, _, _, cx| {
                                if let Some(form) = app.workspace_form.as_mut().filter(|form| {
                                    !form.capture_from_terminal
                                        && !WorkspaceSplitTree::is_custom(&form.layout)
                                }) {
                                    let index = form.sessions.len();
                                    form.sessions.push(WorkspaceSession::new(
                                        "Local shell",
                                        WorkspaceSessionKind::Local,
                                        index,
                                    ));
                                    form.host_picker_open = false;
                                    app.inspector_mark_dirty(cx);
                                    cx.notify();
                                }
                            }),
                        ),
                    );
                }
                if let HostState::Loaded(hosts) = &self.hosts {
                    for host in hosts.iter().filter(|host| {
                        host.name.to_lowercase().contains(&query)
                            || host.destination.host().to_lowercase().contains(&query)
                    }) {
                        let kind = match host.protocol() {
                            shellumi_core::ConnectionProtocol::Ssh => WorkspaceSessionKind::Ssh,
                            shellumi_core::ConnectionProtocol::Mosh => WorkspaceSessionKind::Mosh,
                            shellumi_core::ConnectionProtocol::Telnet => {
                                WorkspaceSessionKind::Telnet
                            }
                            shellumi_core::ConnectionProtocol::Serial => {
                                WorkspaceSessionKind::Serial
                            }
                            _ => continue,
                        };
                        if shown == 48 {
                            list = list.child(caption("Type more to narrow the host list."));
                            break;
                        }
                        shown += 1;
                        let session = WorkspaceSession::new(&host.name, kind, 0)
                            .with_host(host.id)
                            .with_destination(host.destination.clone());
                        list = list.child(
                            combo_box_option(
                                ("workspace-add-ssh", host.id as u64),
                                host.name.clone(),
                                false,
                            )
                            .on_click(cx.listener(
                                move |app, _, _, cx| {
                                    if let Some(form) = app.workspace_form.as_mut().filter(|form| {
                                        !form.capture_from_terminal
                                            && !WorkspaceSplitTree::is_custom(&form.layout)
                                    }) {
                                        form.sessions.push(session.clone());
                                        form.host_picker_open = false;
                                        app.inspector_mark_dirty(cx);
                                        cx.notify();
                                    }
                                },
                            )),
                        );
                    }
                }
                if shown == 0 && !"local shell".contains(&query) {
                    list = list.child(caption("No matching terminal hosts."));
                }
                list
            });
            sessions = sessions.child(inline_picker(trigger, menu));
        }
        if form.sessions.len() < 2 {
            sessions = sessions.child(div().text_sm().text_color(text_secondary()).child(
                "Add at least two terminal panes. To open just one host, connect from Hosts.",
            ));
        }
        body = body.child(simple_section("Terminal sessions", sessions));

        let is_saving = form.saving;
        let footer = InspectorShell::footer_surface()
            .flex()
            .items_center()
            .justify_end()
            .gap_2()
            .child(
                AppButton::with_icon(
                    "workspace-inspector-cancel-btn",
                    "Cancel",
                    ButtonVariant::Ghost,
                    ActionIcon::Close,
                )
                .on_click(cx.listener(|app, _, _, cx| {
                    app.inspector_back(cx);
                })),
            )
            .child(
                AppButton::with_icon(
                    "workspace-inspector-save-btn",
                    if is_saving { "Saving…" } else { "Save" },
                    ButtonVariant::Primary,
                    ActionIcon::Save,
                )
                .on_click(cx.listener(|app, _, _, cx| {
                    if let Some(f) = &app.workspace_form {
                        if !f.saving {
                            app.save_workspace_inspector(cx);
                        }
                    }
                })),
            );

        InspectorShell::new(header, body, Some(footer), self.active_inspector_width())
    }

    /// Open workspace inspector in a specific mode.
    pub(crate) fn open_workspace_inspector_mode(
        &mut self,
        workspace_id: Option<i64>,
        mode: InspectorMode,
        cx: &mut Context<Self>,
    ) {
        if workspace_id.is_some_and(|id| !self.desktop_workspaces().any(|w| w.id == id)) {
            return;
        }
        let vault_id = self.active_vault_id.clone();
        let target = InspectorTarget::Workspace(workspace_id);
        if self
            .inspector_coordinator
            .open(vault_id, target, mode, None)
        {
            if mode == InspectorMode::Edit || mode == InspectorMode::Create {
                let existing =
                    workspace_id.and_then(|id| self.desktop_workspaces().find(|w| w.id == id));
                let name_val = existing.map(|w| w.name.as_str()).unwrap_or("");
                let desc_val = existing
                    .and_then(|w| w.description.as_deref())
                    .unwrap_or("");
                let layout_val = existing
                    .map(|w| w.layout.clone())
                    .unwrap_or_else(|| WorkspaceLayout::SplitVertical.as_str().into());

                let name = cx.new(|cx| TextInput::new(cx, name_val, "Workspace name"));
                let description =
                    cx.new(|cx| TextInput::new(cx, desc_val, "Description (optional)"));

                self.observe_inspector_inputs([&name, &description], cx);

                let host_search = cx.new(|cx| TextInput::new(cx, "", "Search terminal hosts"));
                cx.observe(&host_search, |app, field, cx| {
                    if app
                        .workspace_form
                        .as_ref()
                        .is_some_and(|form| form.host_search == field)
                    {
                        cx.notify();
                    }
                })
                .detach();
                self.workspace_form = Some(WorkspaceFormState {
                    host_picker_open: false,
                    host_search,
                    id: workspace_id,
                    sessions: existing
                        .map(|workspace| workspace.sessions.clone())
                        .unwrap_or_default(),
                    original: existing.cloned(),
                    capture_from_terminal: false,
                    name,
                    layout: layout_val,
                    description,
                    error: None,
                    saving: false,
                });
            } else {
                self.workspace_form = None;
            }
        }
        cx.notify();
    }

    pub(crate) fn open_captured_workspace_draft(
        &mut self,
        default_name: String,
        layout: String,
        sessions: Vec<WorkspaceSession>,
        cx: &mut Context<Self>,
    ) {
        if self.inspector_coordinator.is_dirty() {
            let _ = self.inspector_coordinator.request_navigation(
                super::NavigationRequest::CaptureWorkspace {
                    name: default_name,
                    layout,
                    sessions,
                },
            );
            cx.notify();
            return;
        }
        if !self.inspector_coordinator.open(
            self.active_vault_id.clone(),
            InspectorTarget::Workspace(None),
            InspectorMode::Create,
            None,
        ) {
            return;
        }
        let name = cx.new(|cx| TextInput::new(cx, &default_name, "Workspace name"));
        let description = cx.new(|cx| TextInput::new(cx, "", "Description (optional)"));
        self.observe_inspector_inputs([&name, &description], cx);
        self.workspace_form = Some(WorkspaceFormState {
            host_picker_open: false,
            host_search: cx.new(|cx| TextInput::new(cx, "", "Search terminal hosts")),
            id: None,
            sessions,
            original: None,
            capture_from_terminal: true,
            name,
            layout,
            description,
            error: None,
            saving: false,
        });
        self.invalidate_layout();
        cx.notify();
    }

    /// Save workspace inspector form data.
    pub(crate) fn save_workspace_inspector(&mut self, cx: &mut Context<Self>) {
        let Some(gen) = self.inspector_coordinator.start_save() else {
            return;
        };

        let Some(form) = &mut self.workspace_form else {
            return;
        };

        let active_vid = self.active_vault_id.clone();
        let name = form.name.read(cx).value().trim().to_string();
        let desc = form.description.read(cx).value().trim().to_string();
        let layout_str = form.layout.clone();
        let id = form.id;
        let original = form.original.clone();
        let captured = form.capture_from_terminal;
        let sessions = match prepare_workspace_sessions(&layout_str, &form.sessions) {
            Ok(sessions) => sessions,
            Err(error) => {
                form.error = Some(error.clone());
                self.inspector_coordinator
                    .fail_save(&active_vid, gen, error);
                cx.notify();
                return;
            }
        };

        if name.is_empty() {
            form.error = Some("Workspace name is required.".into());
            self.inspector_coordinator.fail_save(
                &active_vid,
                gen,
                "Workspace name is required.".into(),
            );
            cx.notify();
            return;
        }

        form.saving = true;
        form.error = None;
        let Some(db_path) = self.active_vault_db_path() else {
            let error = "Vault storage is unavailable.".to_string();
            self.inspector_coordinator
                .fail_save(&active_vid, gen, error.clone());
            if let Some(form) = &mut self.workspace_form {
                form.saving = false;
                form.error = Some(error);
            }
            cx.notify();
            return;
        };
        let active_vault_id = self.active_vault_id.clone();
        let active_vault_id_task = active_vault_id.clone();
        let vault_key = self.active_vault_key();
        let name_for_msg = name.clone();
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
                let desc_opt = if desc.is_empty() {
                    None
                } else {
                    Some(desc.as_str())
                };
                let saved_id = match id {
                    Some(existing_id) => {
                        let existing = store
                            .get_workspace(existing_id)
                            .await
                            .map_err(|e| e.to_string())?
                            .ok_or("Workspace was deleted. Reopen the editor.")?;
                        if original.as_ref() != Some(&existing) {
                            return Err(
                                "Workspace changed while editing. Reopen it before saving.".into(),
                            );
                        }
                        if !store
                            .update_workspace(
                                existing_id,
                                &name,
                                desc_opt,
                                &layout_str,
                                &sessions,
                                &existing.tags,
                            )
                            .await
                            .map_err(|e| e.to_string())?
                        {
                            return Err("Workspace no longer exists.".into());
                        }
                        existing_id
                    }
                    None => store
                        .add_workspace(&name, desc_opt, &layout_str, &sessions, &[])
                        .await
                        .map_err(|e| e.to_string())?,
                };
                Ok::<i64, String>(saved_id)
            })
        });

        cx.spawn(async move |app, cx| {
            let res = task.await;
            let _ = app.update(cx, |app, cx| {
                if let Some(ref mut f) = app.workspace_form {
                    f.saving = false;
                }
                match res {
                    Ok(saved_id) => {
                        let target = InspectorTarget::Workspace(Some(saved_id));
                        let ok =
                            app.inspector_coordinator
                                .complete_save(&active_vault_id, gen, target);
                        if !ok {
                            tracing::warn!(
                                originating_vault = %active_vault_id,
                                current_vault = %app.active_vault_id,
                                gen = gen,
                                "Discarded stale save completion for workspace"
                            );
                            return;
                        }

                        app.workspace_form = None;
                        app.load_workspaces(cx);
                        app.desktop.message =
                            Some(format!("Workspace '{}' saved successfully", name_for_msg));

                        if let Some(req) = app.inspector_coordinator.take_pending_guard() {
                            app.apply_navigation_request(req, None, cx);
                        } else if captured {
                            app.inspector_close(cx);
                            app.invalidate_layout();
                        } else {
                            app.open_workspace_inspector_mode(
                                Some(saved_id),
                                crate::ui::inspector::InspectorMode::View,
                                cx,
                            );
                        }
                    }
                    Err(err) => {
                        if let Some(ref mut f) = app.workspace_form {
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

    /// Delete a workspace.
    pub(crate) fn delete_workspace_inspector(&mut self, id: i64, cx: &mut Context<Self>) {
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
                let deleted = store
                    .delete_workspace(id)
                    .await
                    .map_err(|e| e.to_string())?;
                if !deleted {
                    return Err(format!("Workspace with ID {id} not found"));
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
                            app.load_workspaces(cx);
                            app.inspector_close(cx);
                            app.desktop.message = Some("Workspace deleted successfully".into());
                        }
                    }
                    Err(e) => {
                        app.desktop.message = Some(format!("Failed to delete workspace: {e}"));
                    }
                }
                cx.notify();
            });
        })
        .detach();
    }
}

// Existing unsupported session kinds are preserved rather than silently converted.
fn prepare_workspace_sessions(
    layout: &str,
    sessions: &[WorkspaceSession],
) -> Result<Vec<WorkspaceSession>, String> {
    let count = sessions.len();
    if !(2..=8).contains(&count) {
        return Err("A workspace must contain two to eight terminal panes.".into());
    }
    let custom = WorkspaceSplitTree::decode(layout, count)?.is_some();
    let valid = custom
        || matches!(
            WorkspaceLayout::parse(layout),
            Some(
                WorkspaceLayout::SplitVertical
                    | WorkspaceLayout::SplitHorizontal
                    | WorkspaceLayout::DualGrid
            )
        );
    if !valid {
        return Err("Add terminal panes matching the selected layout preset.".into());
    }
    let mut result = sessions.to_vec();
    for (index, session) in result.iter_mut().enumerate() {
        session.pane_index = index;
    }
    Ok(result)
}

#[cfg(test)]
mod membership_tests {
    use super::*;

    #[test]
    fn rejects_single_panes_but_preserves_repeated_hosts() {
        let session = WorkspaceSession::new("Router", WorkspaceSessionKind::Ssh, 0).with_host(5);
        assert!(prepare_workspace_sessions("single", std::slice::from_ref(&session)).is_err());
        assert!(prepare_workspace_sessions("vertical", std::slice::from_ref(&session)).is_err());
        let panes = prepare_workspace_sessions("vertical", &[session.clone(), session]).unwrap();
        assert_eq!(panes[0].host_id, panes[1].host_id);
        assert_eq!(panes[1].pane_index, 1);
    }

    #[test]
    fn captured_layout_validates_without_selecting_a_preset() {
        let sessions = vec![
            WorkspaceSession::new("One", WorkspaceSessionKind::Local, 0),
            WorkspaceSession::new("Two", WorkspaceSessionKind::Local, 1),
        ];
        let tree = WorkspaceSplitTree::Split {
            vertical: true,
            ratio: 0.63,
            first: Box::new(WorkspaceSplitTree::Pane { index: 0 }),
            second: Box::new(WorkspaceSplitTree::Pane { index: 1 }),
        };
        let layout = tree.encode(sessions.len()).unwrap();
        assert_eq!(
            prepare_workspace_sessions(&layout, &sessions).unwrap(),
            sessions
        );
        assert_eq!(WorkspaceSplitTree::decode(&layout, 2).unwrap(), Some(tree));
    }

    #[test]
    fn rejects_empty_workspace_and_preserves_four_pane_membership() {
        assert!(prepare_workspace_sessions("single", &[]).is_err());
        let sessions: Vec<_> = (0..4)
            .map(|index| {
                WorkspaceSession::new(format!("Node {index}"), WorkspaceSessionKind::Ssh, 9)
                    .with_host(index as i64 + 1)
                    .with_broadcast_excluded(index == 3)
            })
            .collect();
        assert!(prepare_workspace_sessions("single", &sessions).is_err());
        let saved = prepare_workspace_sessions("grid", &sessions).unwrap();
        assert_eq!(saved.len(), 4);
        for (index, session) in saved.iter().enumerate() {
            assert_eq!(session.pane_index, index);
            assert_eq!(session.host_id, sessions[index].host_id);
            assert_eq!(
                session.excluded_from_broadcast,
                sessions[index].excluded_from_broadcast
            );
        }
    }
}
