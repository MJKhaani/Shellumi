#![allow(dead_code, unused_imports)]
//! Unified Inspector state machine, coordinator, and typed drafts.

pub(in crate::ui) mod choices;
pub mod coordinator;
pub mod drafts;
pub mod group;
pub mod host;
pub mod identity;
pub mod provider;
pub mod snippet;
pub(crate) mod snippet_package;
pub mod team;
pub mod tunnel;
pub mod vault;
pub mod workspace;

pub use coordinator::{
    AsyncOperationState, InspectorCoordinator, InspectorMode, InspectorState, InspectorTarget,
    NavigationRequest,
};
pub use drafts::*;
use shellumi_ui::components::action_icon::ActionIcon;

use crate::ui::components::button::{AppButton, ButtonVariant};
use crate::Shellumi;
use gpui::{div, prelude::*, Context, Div, IntoElement, ParentElement, Window};

impl Shellumi {
    /// Open the host inspector with target host ID and mode.
    pub(crate) fn open_host_inspector(
        &mut self,
        host_id: Option<i64>,
        mode: InspectorMode,
        cx: &mut Context<Self>,
    ) {
        let vault_id = self.active_vault_id.clone();
        let target = InspectorTarget::Host(host_id);
        if self
            .inspector_coordinator
            .open(vault_id, target, mode, None)
        {
            self.selected_host_id = host_id;
            self.group_inspector = None;
            if mode == InspectorMode::Edit || mode == InspectorMode::Create {
                let host_to_edit = if let Some(id) = host_id {
                    let hosts = match &self.hosts {
                        crate::HostState::Loaded(hosts) => hosts.as_slice(),
                        _ => &[],
                    };
                    hosts.iter().find(|h| h.id == id).cloned()
                } else {
                    None
                };
                self.edit_host(host_to_edit.as_ref(), cx);
            }
        }
        cx.notify();
    }

    /// Select a host from grid or list, replacing whatever inspector was open.
    pub(crate) fn inspector_select_host(&mut self, host_id: i64, cx: &mut Context<Self>) {
        let target = InspectorTarget::Host(Some(host_id));
        if self.inspector_coordinator.is_open()
            && self.inspector_coordinator.active().map(|a| &a.target) == Some(&target)
        {
            if self.inspector_coordinator.is_dirty() {
                let _ = self.inspector_coordinator.request_close();
            } else {
                self.inspector_coordinator.close();
                self.selected_host_id = None;
            }
            self.invalidate_layout();
        } else {
            let vault_id = self.active_vault_id.clone();
            if self
                .inspector_coordinator
                .open(vault_id, target, InspectorMode::View, None)
            {
                self.selected_host_id = Some(host_id);
                self.group_inspector = None;
                self.invalidate_layout();
            }
        }
        cx.notify();
    }

    /// Select a group, replacing whatever inspector was open.
    pub(crate) fn inspector_select_group(&mut self, group_name: &str, cx: &mut Context<Self>) {
        let target = InspectorTarget::Group(Some(group_name.to_string()));
        if self
            .inspector_coordinator
            .active()
            .map(|state| &state.target)
            == Some(&target)
        {
            self.inspector_close(cx);
            self.invalidate_layout();
            return;
        }
        let vault_id = self.active_vault_id.clone();
        if self
            .inspector_coordinator
            .open(vault_id, target, InspectorMode::View, None)
        {
            self.selected_host_id = None;
            self.open_group_inspector(group_name, cx);
            self.invalidate_layout();
        }
        cx.notify();
    }

    /// Enter a group without bypassing the unified inspector's unsaved-edit guard.
    pub(crate) fn browse_host_group(&mut self, group: &str, cx: &mut Context<Self>) {
        self.browse_host_group_path(Some(group), cx);
    }

    pub(crate) fn browse_host_group_path(&mut self, group: Option<&str>, cx: &mut Context<Self>) {
        if !self.inspector_coordinator.request_navigation(
            crate::ui::inspector::NavigationRequest::BrowseGroup(group.map(str::to_owned)),
        ) {
            cx.notify();
            return;
        }
        self.inspector_close(cx);
        self.selected_group = group.map(str::to_owned);
        self.invalidate_layout();
        cx.notify();
    }

    /// Open inspector to create a new host.
    pub(crate) fn inspector_new_host(&mut self, cx: &mut Context<Self>) {
        let target = InspectorTarget::Host(None);
        let vault_id = self.active_vault_id.clone();
        if self
            .inspector_coordinator
            .open(vault_id, target, InspectorMode::Create, None)
        {
            self.selected_host_id = None;
            self.edit_host(None, cx);
        }
        cx.notify();
    }

    /// Open inspector to create a new group.
    pub(crate) fn inspector_new_group(&mut self, cx: &mut Context<Self>) {
        let target = InspectorTarget::Group(None);
        let vault_id = self.active_vault_id.clone();
        if self
            .inspector_coordinator
            .open(vault_id, target, InspectorMode::Create, None)
        {
            self.selected_host_id = None;
            self.open_group_inspector("", cx);
        }
        cx.notify();
    }

    pub(crate) fn inspector_new_child_group(&mut self, parent: &str, cx: &mut Context<Self>) {
        if !self
            .inspector_coordinator
            .request_navigation(NavigationRequest::CreateChildGroup(parent.to_owned()))
        {
            cx.notify();
            return;
        }
        self.clear_inspector_forms();
        let target = InspectorTarget::Group(None);
        if self.inspector_coordinator.open(
            self.active_vault_id.clone(),
            target,
            InspectorMode::Create,
            None,
        ) {
            self.selected_host_id = None;
            self.open_group_inspector_with_parent("", Some(parent), cx);
            self.invalidate_layout();
        }
        cx.notify();
    }

    pub(crate) fn clear_inspector_forms(&mut self) {
        self.form = None;
        self.identity_modal = None;
        self.reset_identity_key_review();
        self.group_inspector = None;
        self.snippet_form = None;
        self.desktop.package_editor = None;
        self.tunnel_form = None;
        self.workspace_form = None;
        self.vault_form = None;
        self.provider_form = None;
        self.team_form = None;
    }

    /// Listen to user-visible field values without retaining a copy of secrets.
    /// A focus, selection or masking notification is not an edit, and a
    /// retired draft's notification must never affect the next editor.
    pub(crate) fn observe_inspector_input(
        &self,
        field: &gpui::Entity<crate::TextInput>,
        cx: &mut Context<Self>,
        after_change: impl Fn(&mut Self, &gpui::Entity<crate::TextInput>, &mut Context<Self>) + 'static,
    ) {
        let Some(active) = self.inspector_coordinator.active() else {
            return;
        };
        let epoch = active.draft_epoch;
        let scope = self.current_vault_scope();
        let mut revision = field.read(cx).content_revision();
        cx.observe(field, move |app, field, cx| {
            let next = field.read(cx).content_revision();
            if next == revision {
                return;
            }
            revision = next;
            if app.current_vault_scope() != scope
                || !app.inspector_coordinator.active().is_some_and(|state| {
                    state.draft_epoch == epoch
                        && matches!(state.mode, InspectorMode::Create | InspectorMode::Edit)
                })
            {
                return;
            }
            after_change(app, &field, cx);
            app.inspector_mark_dirty(cx);
        })
        .detach();
    }

    pub(crate) fn observe_inspector_inputs<'a>(
        &self,
        fields: impl IntoIterator<Item = &'a gpui::Entity<crate::TextInput>>,
        cx: &mut Context<Self>,
    ) {
        for field in fields {
            self.observe_inspector_input(field, cx, |_, _, _| {});
        }
    }

    /// Close inspector (guarded if dirty).
    pub(crate) fn inspector_close(&mut self, cx: &mut Context<Self>) {
        if self.inspector_coordinator.request_close() {
            self.invalidate_invitation_scope();
            self.selected_host_id = None;
            self.clear_inspector_forms();
        }
        cx.notify();
    }

    /// Return from Edit mode to View mode, or close inspector (guarded if dirty).
    pub(crate) fn inspector_back(&mut self, cx: &mut Context<Self>) {
        self.reconcile_identity_draft_dirty(None, cx);
        if let Some(active) = self.inspector_coordinator.active().cloned() {
            match active.mode {
                InspectorMode::Edit => {
                    let vault_id = self.active_vault_id.clone();
                    if self.inspector_coordinator.open(
                        vault_id,
                        active.target.clone(),
                        InspectorMode::View,
                        None,
                    ) {
                        self.clear_inspector_forms();
                    }
                }
                InspectorMode::Create | InspectorMode::View => {
                    self.inspector_close(cx);
                }
            }
        } else {
            self.inspector_close(cx);
        }
        cx.notify();
    }

    /// Mark inspector coordinator draft dirty and refresh UI.
    pub(crate) fn inspector_mark_dirty(&mut self, cx: &mut Context<Self>) {
        if self
            .inspector_coordinator
            .active()
            .is_some_and(|state| matches!(state.target, InspectorTarget::Group(_)))
        {
            if let Some(group) = self
                .group_inspector
                .as_mut()
                .filter(|group| group.inline_identity.is_some())
            {
                group.inline_base_dirty = true;
            }
        }
        self.inspector_coordinator.set_dirty(true);
        cx.notify();
    }

    /// Compute the authoritative workspace layout from measured GPUI workspace bounds.
    /// Before the first layout measurement, conservatively uses `FocusedContent` when open.
    pub(crate) fn active_workspace_layout(&self) -> crate::ui::layout::LayoutGeometry {
        let is_open = self.inspector_coordinator.is_open();
        if let Some(measured_w) = self.measured_workspace_width {
            crate::ui::layout::calculate_workspace_layout(measured_w, is_open, None)
        } else if let Some((width, _, _)) = self.last_window_geometry {
            let sidebar = if !self.sidebar_visible {
                0.0
            } else if self.sidebar_collapsed {
                56.0
            } else {
                crate::theme::MacTheme::SIDEBAR_WIDTH
            };
            crate::ui::layout::calculate_layout(width, sidebar, is_open, None)
        } else if is_open {
            crate::ui::layout::LayoutGeometry {
                presentation: crate::ui::layout::InspectorPresentation::FocusedContent,
                inspector_width: crate::ui::layout::INSPECTOR_PREFERRED_WIDTH,
                primary_content_width: 0.0,
                available_workspace_width: crate::ui::layout::INSPECTOR_PREFERRED_WIDTH,
            }
        } else {
            crate::ui::layout::LayoutGeometry {
                presentation: crate::ui::layout::InspectorPresentation::Side,
                inspector_width: 0.0,
                primary_content_width: crate::ui::layout::MIN_PRIMARY_CONTENT_WIDTH,
                available_workspace_width: crate::ui::layout::MIN_PRIMARY_CONTENT_WIDTH,
            }
        }
    }

    /// Return active inspector width, or None when in FocusedContent mode (takes w_full).
    pub(crate) fn active_inspector_width(&self) -> Option<f32> {
        let geom = self.active_workspace_layout();
        if geom.presentation == crate::ui::layout::InspectorPresentation::FocusedContent {
            None
        } else {
            Some(geom.inspector_width)
        }
    }

    /// Render the unified inspector based on current active target and mode.
    pub(crate) fn render_unified_inspector(
        &mut self,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) -> Div {
        let (target, mode) = if let Some(active) = self.inspector_coordinator.active() {
            (active.target.clone(), active.mode)
        } else {
            return div();
        };

        let geom = self.active_workspace_layout();
        self.current_inspector_width =
            if geom.presentation == crate::ui::layout::InspectorPresentation::FocusedContent {
                None
            } else {
                Some(geom.inspector_width)
            };

        let content = shellumi_ui::density::compact_scope(|| match target {
            InspectorTarget::Host(host_id) => self.render_host_inspector(host_id, mode, window, cx),
            InspectorTarget::Group(group_name) => self.render_group_inspector(group_name, mode, cx),
            InspectorTarget::Identity(identity_id) => {
                self.render_identity_inspector(identity_id, mode, cx)
            }
            InspectorTarget::Snippet(snippet_id) => {
                self.render_snippet_inspector(snippet_id, mode, window, cx)
            }
            InspectorTarget::SnippetPackage(name) => {
                self.render_snippet_package_inspector(name.as_deref(), mode, cx)
            }
            InspectorTarget::Tunnel(tunnel_id) => self.render_tunnel_inspector(tunnel_id, mode, cx),
            InspectorTarget::Workspace(workspace_id) => {
                self.render_workspace_inspector(workspace_id, mode, cx)
            }
            InspectorTarget::Vault(vault_id) => self.render_vault_inspector(vault_id, mode, cx),
            InspectorTarget::Provider(provider_id) => {
                self.render_provider_inspector(provider_id, mode, cx)
            }
            InspectorTarget::TeamMember(member_id) => {
                self.render_team_inspector(member_id, mode, cx)
            }
        });
        shellumi_ui::components::inspector_shell::InspectorShell::dock(
            self.current_inspector_width,
            shellumi_ui::density::inspector_density(content),
        )
    }

    /// Render delete confirmation dialog if requested.
    pub(crate) fn render_delete_confirm_dialog(&mut self, cx: &mut Context<Self>) -> Option<Div> {
        let target = self.delete_confirm.clone()?;
        let legacy_count = match &target {
            crate::DeleteTarget::LegacySnippets { reviewed, .. } => Some(reviewed.len()),
            _ => None,
        };
        let (obj_type, obj_name) = match &target {
            crate::DeleteTarget::Host(_, name) => ("host", name.clone()),
            crate::DeleteTarget::Group(name) => ("group", name.clone()),
            crate::DeleteTarget::Identity(_, name) => ("identity", name.clone()),
            crate::DeleteTarget::Snippet(_, name) => ("snippet", name.clone()),
            crate::DeleteTarget::LegacySnippets { .. } => ("legacy snippets", String::new()),
            crate::DeleteTarget::Tunnel(_, name) => ("tunnel", name.clone()),
            crate::DeleteTarget::Workspace(_, name) => ("workspace", name.clone()),
            crate::DeleteTarget::Vault(_, name) => ("vault", name.clone()),
            crate::DeleteTarget::Provider(_, name) => ("cloud provider", name.clone()),
            crate::DeleteTarget::TeamMember(_, name) => ("team member", name.clone()),
        };

        let confirm_btn = AppButton::with_icon(
            "confirm-delete-alert-btn",
            format!("Delete {}", obj_type),
            ButtonVariant::Danger,
            ActionIcon::Trash,
        )
        .on_click(cx.listener(move |app, _, _, cx| {
            match &target {
                crate::DeleteTarget::Host(id, _) => {
                    app.delete_host(*id, cx);
                }
                crate::DeleteTarget::Group(name) => {
                    app.delete_group_inspector(name, cx);
                }
                crate::DeleteTarget::Identity(id, _) => {
                    app.delete_identity(*id, cx);
                }
                crate::DeleteTarget::Snippet(id, _) => {
                    app.delete_snippet_inspector(*id, cx);
                }
                crate::DeleteTarget::LegacySnippets {
                    vault_id,
                    generation,
                    reviewed,
                } => {
                    app.remove_legacy_snippets(vault_id, *generation, reviewed.clone(), cx);
                }
                crate::DeleteTarget::Tunnel(id, _) => {
                    app.delete_tunnel_inspector(*id, cx);
                }
                crate::DeleteTarget::Workspace(id, _) => {
                    app.delete_workspace_inspector(*id, cx);
                }
                crate::DeleteTarget::Vault(id, _) => {
                    app.delete_vault_inspector(id, cx);
                }
                crate::DeleteTarget::Provider(id, _) => {
                    app.delete_provider_inspector(id.clone(), cx);
                }
                crate::DeleteTarget::TeamMember(id, _) => {
                    app.delete_team_member_inspector(id, cx);
                }
            }
            app.delete_confirm = None;
            cx.notify();
        }));

        let cancel_btn = AppButton::with_icon(
            "cancel-delete-alert-btn",
            "Cancel",
            ButtonVariant::Ghost,
            ActionIcon::Trash,
        )
        .on_click(cx.listener(|app, _, _, cx| {
            app.delete_confirm = None;
            cx.notify();
        }));

        if let Some(count) = legacy_count {
            use crate::ui::components::{alert_backdrop, alert_dialog};
            return Some(alert_backdrop(alert_dialog(
                "Remove legacy snippets?",
                format!("Delete {count} snippets that do not belong to a saved package in this vault? This also clears startup links to those snippets. Your saved packages are kept."),
                None,
                true,
                div().flex().justify_end().gap_2().child(cancel_btn).child(confirm_btn),
            )));
        }

        Some(crate::ui::components::delete_confirmation_dialog(
            obj_type,
            &obj_name,
            confirm_btn,
            cancel_btn,
        ))
    }

    /// Render unsaved changes guard dialog if active.
    pub(crate) fn render_unsaved_changes_guard(&mut self, cx: &mut Context<Self>) -> Option<Div> {
        if !self.inspector_coordinator.is_guard_active() {
            return None;
        }

        let obj_name = self
            .inspector_coordinator
            .active()
            .map(|s| match &s.target {
                InspectorTarget::Host(Some(id)) => {
                    let hosts = match &self.hosts {
                        crate::HostState::Loaded(hosts) => hosts.as_slice(),
                        _ => &[],
                    };
                    hosts
                        .iter()
                        .find(|h| h.id == *id)
                        .map(|h| h.name.clone())
                        .unwrap_or_else(|| "Host".into())
                }
                InspectorTarget::Host(None) => "New Host".into(),
                InspectorTarget::Group(Some(name)) => name.clone(),
                InspectorTarget::Group(None) => "New Group".into(),
                InspectorTarget::SnippetPackage(Some(name)) => name.clone(),
                InspectorTarget::SnippetPackage(None) => "New package".into(),
                _ => "Item".into(),
            })
            .unwrap_or_else(|| "Item".into());

        let keep_btn = AppButton::with_icon(
            "guard-keep-editing-btn",
            "Keep Editing",
            ButtonVariant::Ghost,
            ActionIcon::Edit,
        )
        .on_click(cx.listener(|app, _, _, cx| {
            app.inspector_coordinator.cancel_guard();
            cx.notify();
        }));

        let discard_btn = AppButton::with_icon(
            "guard-discard-btn",
            "Discard",
            ButtonVariant::Secondary,
            ActionIcon::Trash,
        )
        .on_click(cx.listener(|app, _, window, cx| {
            app.inspector_confirm_discard(Some(window), cx);
        }));

        let save_btn = AppButton::with_icon(
            "guard-save-btn",
            "Save",
            ButtonVariant::Primary,
            ActionIcon::Save,
        )
        .on_click(cx.listener(|app, _, _, cx| {
            app.inspector_save(cx);
        }));

        Some(crate::ui::components::unsaved_changes_guard_dialog(
            obj_name,
            keep_btn,
            discard_btn,
            save_btn,
        ))
    }

    /// Save whatever is currently dirty in inspector.
    pub(crate) fn inspector_save(&mut self, cx: &mut Context<Self>) {
        if let Some(active) = self.inspector_coordinator.active() {
            match &active.target {
                InspectorTarget::Host(_) => self.save_host(cx),
                InspectorTarget::Group(_) => self.save_group_inspector(cx),
                InspectorTarget::Identity(_) => self.save_identity_modal(cx),
                InspectorTarget::Snippet(_) => self.save_snippet_inspector(cx),
                InspectorTarget::SnippetPackage(_) => self.persist_package_editor(cx),
                InspectorTarget::Tunnel(_) => self.save_tunnel_inspector(cx),
                InspectorTarget::Workspace(_) => self.save_workspace_inspector(cx),
                InspectorTarget::Vault(_) => self.save_vault_inspector(cx),
                InspectorTarget::Provider(_) => self.save_provider_inspector(cx),
                InspectorTarget::TeamMember(_) => self.save_team_inspector(cx),
            }
        }
    }

    /// Apply confirmed navigation request (target, close, vault, page).
    pub(crate) fn apply_navigation_request(
        &mut self,
        req: crate::ui::inspector::NavigationRequest,
        window: Option<&mut Window>,
        cx: &mut Context<Self>,
    ) {
        match req {
            NavigationRequest::SwitchTarget(target, mode) => {
                match target {
                    InspectorTarget::Host(id) => self.open_host_inspector(id, mode, cx),
                    InspectorTarget::Identity(id) => {
                        self.open_identity_inspector_mode(id, mode, cx)
                    }
                    InspectorTarget::Group(Some(name)) => {
                        self.open_group_inspector_mode(&name, mode, cx)
                    }
                    InspectorTarget::Group(None) => self.inspector_new_group(cx),
                    InspectorTarget::Snippet(id) => self.open_snippet_inspector_mode(id, mode, cx),
                    InspectorTarget::SnippetPackage(name) => {
                        self.open_package_inspector(name, mode, cx)
                    }
                    InspectorTarget::Tunnel(id) => self.open_tunnel_inspector_mode(id, mode, cx),
                    InspectorTarget::Workspace(id) => {
                        self.open_workspace_inspector_mode(id, mode, cx)
                    }
                    InspectorTarget::Vault(id) => self.open_vault_inspector_mode(id, mode, cx),
                    InspectorTarget::Provider(id) => {
                        self.open_provider_inspector_mode(id, mode, cx)
                    }
                    InspectorTarget::TeamMember(id) => self.open_team_inspector_mode(id, mode, cx),
                }
                self.invalidate_layout();
            }
            NavigationRequest::CloseInspector => {
                self.inspector_close(cx);
                self.invalidate_layout();
            }
            crate::ui::inspector::NavigationRequest::SwitchVault(new_vault_id) => {
                let vname = self
                    .available_vaults
                    .iter()
                    .find(|v| v.id == new_vault_id)
                    .map(|v| v.name.clone())
                    .unwrap_or_else(|| new_vault_id.clone());
                self.switch_vault(new_vault_id, vname, window, cx);
            }
            NavigationRequest::SwitchPage(page) => self.navigate_page(page, window, cx),
            crate::ui::inspector::NavigationRequest::BrowseGroup(group) => {
                self.browse_host_group_path(group.as_deref(), cx);
            }
            NavigationRequest::CreateChildGroup(parent) => {
                self.inspector_new_child_group(&parent, cx)
            }
            NavigationRequest::CaptureWorkspace {
                name,
                layout,
                sessions,
            } => {
                self.open_captured_workspace_draft(name, layout, sessions, cx);
            }
            crate::ui::inspector::NavigationRequest::SwitchTab(idx) => {
                if let Some(win) = window {
                    self.select_tab(idx, win, cx);
                } else {
                    self.page = None;
                    self.active_tab_idx = idx;
                    cx.notify();
                }
            }
            crate::ui::inspector::NavigationRequest::CloseTab(tab_id) => {
                if let Some(win) = window {
                    self.close_tab(tab_id, win, cx);
                } else {
                    self.pending_window_action = Some(crate::PendingWindowAction::CloseTab(tab_id));
                    cx.notify();
                }
            }
            crate::ui::inspector::NavigationRequest::QuitApplication => {
                self.pending_window_action = Some(crate::PendingWindowAction::QuitApp);
                cx.notify();
            }
            crate::ui::inspector::NavigationRequest::CloseWindow => {
                self.inspector_coordinator.close();
                if let Some(win) = window {
                    self.approved_close_once = true;
                    win.remove_window();
                } else {
                    self.pending_window_action = Some(crate::PendingWindowAction::CloseWindow);
                    cx.notify();
                }
            }
        }
    }

    /// Confirm discard of unsaved changes and navigate to requested target.
    pub(crate) fn inspector_confirm_discard(
        &mut self,
        window: Option<&mut Window>,
        cx: &mut Context<Self>,
    ) {
        if let Some(req) = self.inspector_coordinator.take_discarded_navigation() {
            self.clear_inspector_forms();
            self.selected_host_id = None;
            self.apply_navigation_request(req, window, cx);
        }
        cx.notify();
    }
}
