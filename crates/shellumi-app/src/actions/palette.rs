//! Palette actions.
use super::*;

#[derive(Default)]
struct PaletteContext {
    active_tab: bool,
    terminal: bool,
    can_split: bool,
    can_broadcast: bool,
    can_save_workspace: bool,
    can_run_snippet: bool,
    can_run_batch: bool,
    vault_unlocked: bool,
    vault_locked: bool,
    can_sync: bool,
}

impl PaletteContext {
    fn allows(&self, action: &PaletteAction) -> bool {
        match action {
            PaletteAction::CloseActiveTab => self.active_tab,
            PaletteAction::SplitVertical | PaletteAction::SplitHorizontal => self.can_split,
            PaletteAction::ToggleBroadcastInput => self.can_broadcast,
            PaletteAction::SaveCurrentLayoutAsWorkspace => self.can_save_workspace,
            PaletteAction::OpenSnippetsDrawer => self.terminal,
            PaletteAction::ExecuteSnippet { .. } => self.can_run_snippet,
            PaletteAction::ExecuteBatchSnippet { .. } => self.can_run_batch,
            PaletteAction::ConnectHost { .. }
            | PaletteAction::ConnectSftp { .. }
            | PaletteAction::LoadWorkspace { .. }
            | PaletteAction::AddNewHost
            | PaletteAction::AddNewSnippet
            | PaletteAction::AddNewTunnel
            | PaletteAction::LockActiveVault => self.vault_unlocked,
            PaletteAction::UnlockActiveVault => self.vault_locked,
            PaletteAction::TriggerSync => self.can_sync,
            // These entries don't have an independent desktop action matching
            // their labels. Keep them out of the palette until they do.
            PaletteAction::OpenConflictResolver
            | PaletteAction::SyncCloudInfrastructure
            | PaletteAction::ToggleMultiplayerCollaboration => false,
            PaletteAction::QuickConnect
            | PaletteAction::NewLocalTerminal
            | PaletteAction::NavigateToHosts
            | PaletteAction::SwitchToTab(_)
            | PaletteAction::OpenTeamCollaboration
            | PaletteAction::OpenInfrastructureManager
            | PaletteAction::OpenManagedDiscovery
            | PaletteAction::ImportAnsibleInventory
            | PaletteAction::ExportAnsibleInventory
            | PaletteAction::RunDiagnostics
            | PaletteAction::RunBenchmarks
            | PaletteAction::OpenMobileSimulator
            | PaletteAction::OpenShellIntegrationModal
            | PaletteAction::OpenSessionRecordings
            | PaletteAction::OpenVaultInNewWindow { .. } => true,
        }
    }
}

impl Shellumi {
    fn palette_context(&self) -> PaletteContext {
        let tab = if self.page.is_none() {
            self.active_tab_idx.and_then(|index| self.tabs.get(index))
        } else {
            None
        };
        let terminal = tab.filter(|tab| {
            !tab.panes.is_empty()
                && !matches!(tab.kind, SessionKind::RemoteDesktop | SessionKind::Sftp)
        });
        let vault_configured = self.active_vault_db_path().is_some();
        let vault_locked = vault_configured
            && (self.unlock_vault_modal.is_some()
                || self
                    .available_vaults
                    .iter()
                    .any(|vault| vault.id == self.active_vault_id && vault.is_locked));
        let vault_unlocked = vault_configured && !vault_locked;
        let can_sync = vault_unlocked
            && !self.drive_sync_in_progress
            && !matches!(self.sync_status, AppSyncStatus::Syncing)
            && (self.is_active_vault_remote()
                || self
                    .drive_consent
                    .as_ref()
                    .is_some_and(|(id, enabled)| id == &self.active_vault_id && *enabled));
        PaletteContext {
            active_tab: tab.is_some(),
            terminal: terminal.is_some(),
            can_split: terminal.is_some_and(|tab| tab.panes.len() < 8)
                && self.unlock_vault_modal.is_none()
                && matches!(self.hosts, HostState::Loaded(_)),
            can_broadcast: self.broadcast_pane_count().is_some(),
            can_save_workspace: vault_unlocked && terminal.is_some_and(|tab| tab.panes.len() >= 2),
            can_run_snippet: terminal
                .and_then(|tab| tab.panes.get(tab.active_pane_idx))
                .is_some_and(|pane| pane.session.is_some() && pane.imported_ssh_key.is_none()),
            can_run_batch: vault_unlocked
                && matches!(&self.hosts, HostState::Loaded(hosts) if hosts.iter().any(|h| h.protocol() == ConnectionProtocol::Ssh)),
            vault_unlocked,
            vault_locked,
            can_sync,
        }
    }

    pub(crate) fn open_command_palette(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        if self.command_palette.is_some() {
            return;
        }
        let return_focus = window.focused(cx);
        let mut registry = PaletteRegistry::with_static_actions();

        // 1. Saved hosts
        if let HostState::Loaded(hosts) = &self.hosts {
            for h in hosts {
                let protocol = h.protocol();
                let dest_str = if protocol == ConnectionProtocol::Serial {
                    format!("Serial: {}", h.destination.host())
                } else {
                    format!(
                        "{}: {}@{}:{}",
                        protocol.display_name(),
                        h.destination.username(),
                        h.destination.host(),
                        h.destination.port()
                    )
                };
                registry.register(
                    PaletteCommand::new(
                        format!("host:{}", h.id),
                        format!("Connect to {}", h.name),
                        dest_str,
                        PaletteCategory::Host,
                        PaletteAction::ConnectHost {
                            host_id: h.id,
                            host_name: h.name.clone(),
                        },
                    )
                    .with_keywords(h.tags.clone()),
                );

                if protocol.supports_sftp() {
                    registry.register(
                        PaletteCommand::new(
                            format!("sftp:{}", h.id),
                            format!("Open SFTP: {}", h.name),
                            format!("SFTP file transfer session with {}", h.name),
                            PaletteCategory::Sftp,
                            PaletteAction::ConnectSftp {
                                host_id: h.id,
                                host_name: h.name.clone(),
                            },
                        )
                        .with_keywords(h.tags.clone()),
                    );
                }
            }
        }

        // 2. Saved snippets
        for s in &self.snippets {
            let desc = s.description.clone().unwrap_or_else(|| s.command.clone());
            registry.register(
                PaletteCommand::new(
                    format!("snippet:{}", s.id),
                    format!("Run Snippet: {}", s.name),
                    desc,
                    PaletteCategory::Snippet,
                    PaletteAction::ExecuteSnippet {
                        snippet_id: s.id,
                        snippet_name: s.name.clone(),
                    },
                )
                .with_keywords(s.tags.clone()),
            );
            registry.register(PaletteCommand::batch_from_snippet(s.id, &s.name));
        }

        // 3. Tab switching
        for (i, tab) in self.tabs.iter().enumerate() {
            registry.register(PaletteCommand::new(
                format!("tab:{}", tab.id),
                format!("Switch to Tab {}: {}", i + 1, tab.name),
                format!("Bring session '{}' to foreground", tab.name),
                PaletteCategory::Navigation,
                PaletteAction::SwitchToTab(i),
            ));
        }

        // 4. Saved workspaces
        for w in self.desktop_workspaces() {
            registry.register(
                PaletteCommand::workspace_from_saved(w.id, &w.name, w.layout.as_str())
                    .with_keywords(w.tags.clone()),
            );
        }

        // 5. Vault multi-window and security actions
        registry.register(
            PaletteCommand::new(
                "vault:open-new-window",
                format!("Open Vault in New Window: {}", self.active_vault),
                format!(
                    "Spawn an independent window scoped to vault '{}'",
                    self.active_vault
                ),
                PaletteCategory::Vault,
                PaletteAction::OpenVaultInNewWindow {
                    vault_id: self.active_vault_id.clone(),
                    vault_name: self.active_vault.clone(),
                },
            )
            .with_shortcut("Cmd+Shift+N"),
        );

        for v in &self.available_vaults {
            if v.id != self.active_vault_id {
                registry.register(PaletteCommand::new(
                    format!("vault:open:{}", v.id),
                    format!("Open Vault in New Window: {}", v.name),
                    format!("Spawn an independent window scoped to vault '{}'", v.name),
                    PaletteCategory::Vault,
                    PaletteAction::OpenVaultInNewWindow {
                        vault_id: v.id.clone(),
                        vault_name: v.name.clone(),
                    },
                ));
            }
        }

        registry.register(PaletteCommand::new(
            "vault:lock-active",
            format!("Lock Active Vault: {}", self.active_vault),
            format!(
                "Protect vault '{}' at rest and require recovery passphrase",
                self.active_vault
            ),
            PaletteCategory::Vault,
            PaletteAction::LockActiveVault,
        ));

        registry.register(PaletteCommand::new(
            "vault:unlock",
            "Unlock Vault…",
            "Enter recovery passphrase to reconstruct vault key and unlock storage",
            PaletteCategory::Vault,
            PaletteAction::UnlockActiveVault,
        ));

        registry.register(PaletteCommand::new(
            "action:add_snippet",
            "Add New Snippet",
            "Create a saved snippet in the inspector",
            PaletteCategory::Snippet,
            PaletteAction::AddNewSnippet,
        ));
        let context = self.palette_context();
        let mut available = PaletteRegistry::new();
        for command in registry.commands() {
            if context.allows(&command.action) {
                available.register(command.clone());
            }
        }

        let input =
            cx.new(|cx| TextInput::new(cx, "", "Type a command, host, snippet, or action…"));
        // Observe edits so search results follow typing without a separate click.
        cx.observe(&input, |app, input, cx| {
            if let Some(palette) = &mut app.command_palette {
                if palette.input == input {
                    palette.selected_idx = 0;
                    cx.notify();
                }
            }
        })
        .detach();
        window.focus(&input.read(cx).focus_handle(cx));
        self.command_palette = Some(CommandPaletteState {
            input,
            registry: available,
            selected_idx: 0,
            return_focus,
        });
        cx.notify();
    }

    pub(crate) fn dismiss_command_palette(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        if let Some(palette) = self.command_palette.take() {
            // GPUI routes shortcuts through the current focus path. Do not leave
            // focus on the palette input after its element is unmounted.
            let target = palette
                .return_focus
                .as_ref()
                .filter(|target| self.focus == **target || self.focus.contains(target, window));
            window.focus(target.unwrap_or(&self.focus));
            cx.notify();
        }
    }

    pub(crate) fn toggle_command_palette(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        if self.command_palette.is_some() {
            self.dismiss_command_palette(window, cx);
        } else {
            self.open_command_palette(window, cx);
        }
    }

    pub(crate) fn command_palette_select_next(&mut self, cx: &mut Context<Self>) {
        if let Some(palette) = &mut self.command_palette {
            let query = palette.input.read(cx).value();
            let count = palette.registry.search(query).len();
            if count > 0 {
                palette.selected_idx = (palette.selected_idx + 1).min(count - 1);
                cx.notify();
            }
        }
    }

    pub(crate) fn command_palette_select_prev(&mut self, cx: &mut Context<Self>) {
        if let Some(palette) = &mut self.command_palette {
            palette.selected_idx = palette.selected_idx.saturating_sub(1);
            cx.notify();
        }
    }

    pub(crate) fn execute_command_palette_selected(
        &mut self,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        let Some(palette) = &self.command_palette else {
            return;
        };
        let query = palette.input.read(cx).value();
        let matches = palette.registry.search(query);
        let action = matches
            .get(palette.selected_idx)
            .map(|m| m.command.action.clone());
        if let Some(action) = action {
            self.execute_palette_action(action, window, cx);
        } else {
            self.dismiss_command_palette(window, cx);
        }
    }

    pub(crate) fn execute_palette_action(
        &mut self,
        action: PaletteAction,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        self.dismiss_command_palette(window, cx);
        if !self.palette_context().allows(&action) {
            tracing::debug!("Palette action is no longer available in the current view");
            return;
        }

        match action {
            PaletteAction::ConnectHost { host_id, .. } => {
                if let HostState::Loaded(hosts) = &self.hosts {
                    if let Some(host) = hosts.iter().find(|h| h.id == host_id).cloned() {
                        self.connect(&host, window, cx);
                    }
                }
            }
            PaletteAction::ConnectSftp { host_id, .. } => {
                if let HostState::Loaded(hosts) = &self.hosts {
                    if let Some(host) = hosts.iter().find(|h| h.id == host_id).cloned() {
                        self.connect_sftp(&host, window, cx);
                    }
                }
            }
            PaletteAction::ExecuteSnippet { snippet_id, .. } => {
                self.insert_snippet(snippet_id, true, cx);
            }
            PaletteAction::ExecuteBatchSnippet { snippet_id, .. } => {
                self.open_batch_modal(snippet_id, cx);
            }
            PaletteAction::QuickConnect => self.trigger_quick_connect(window, cx),
            PaletteAction::TriggerSync => self.trigger_sync(cx),
            PaletteAction::NewLocalTerminal => {
                self.open_local_terminal(window, cx);
            }
            PaletteAction::SplitVertical => {
                self.split_pane(SplitDirection::Vertical, window, cx);
            }
            PaletteAction::SplitHorizontal => {
                self.split_pane(SplitDirection::Horizontal, window, cx);
            }
            PaletteAction::CloseActiveTab => {
                if let Some(idx) = self.active_tab_idx {
                    if let Some(tab) = self.tabs.get(idx) {
                        let id = tab.id;
                        self.close_tab(id, window, cx);
                    }
                }
            }
            PaletteAction::ToggleBroadcastInput => self.toggle_broadcast_mode(cx),
            PaletteAction::SaveCurrentLayoutAsWorkspace => {
                self.save_current_layout_as_workspace(cx);
            }
            PaletteAction::LoadWorkspace { workspace_id, .. } => {
                self.load_workspace(workspace_id, window, cx);
            }
            PaletteAction::OpenSnippetsDrawer => {
                self.snippets_panel_open = true;
                cx.notify();
            }
            PaletteAction::AddNewHost => {
                self.navigate_page("Hosts", Some(window), cx);
                if self.page.is_none() && self.active_tab_idx.is_none() {
                    self.inspector_new_host(cx);
                }
            }
            PaletteAction::AddNewSnippet => {
                self.open_snippet_inspector_mode(
                    None,
                    crate::ui::inspector::InspectorMode::Create,
                    cx,
                );
            }
            PaletteAction::AddNewTunnel => {
                self.open_tunnel_inspector_mode(
                    None,
                    crate::ui::inspector::InspectorMode::Create,
                    cx,
                );
            }
            PaletteAction::NavigateToHosts => {
                self.navigate_page("Hosts", Some(window), cx);
            }
            PaletteAction::SwitchToTab(tab_idx) => {
                if tab_idx < self.tabs.len() {
                    self.select_tab(Some(tab_idx), window, cx);
                }
            }
            PaletteAction::OpenTeamCollaboration => self.open_team_modal(cx),
            PaletteAction::OpenConflictResolver
            | PaletteAction::SyncCloudInfrastructure
            | PaletteAction::ToggleMultiplayerCollaboration => {}
            PaletteAction::OpenInfrastructureManager => {
                if self.page == Some("Discovery") {
                    self.navigate_page("Integrations", Some(window), cx);
                } else {
                    self.open_infra_modal(cx);
                }
            }
            PaletteAction::OpenManagedDiscovery => {
                self.navigate_page("Discovery", Some(window), cx);
            }
            PaletteAction::ImportAnsibleInventory => {
                if self.page == Some("Discovery") {
                    self.navigate_page("Integrations", Some(window), cx);
                    if self.page != Some("Integrations") {
                        return;
                    }
                } else {
                    self.open_infra_modal(cx);
                }
                if let Some(ref mut m) = self.infra_modal {
                    m.active_tab = InfraModalTab::Ansible;
                }
            }
            PaletteAction::ExportAnsibleInventory => {
                self.export_ansible_inventory_file(false, cx);
            }
            PaletteAction::RunDiagnostics => {
                self.open_diagnostics_modal(cx);
            }
            PaletteAction::RunBenchmarks => {
                self.open_benchmarks_modal(cx);
            }
            PaletteAction::OpenMobileSimulator => {
                self.open_mobile_modal(cx);
            }
            PaletteAction::OpenShellIntegrationModal => {
                self.open_shell_integration_modal(cx);
            }
            PaletteAction::OpenSessionRecordings => {
                self.navigate_page("Session Logs", Some(window), cx);
                window.focus(&self.focus);
            }
            PaletteAction::OpenVaultInNewWindow {
                vault_id,
                vault_name,
            } => {
                self.open_vault_in_new_window(vault_id, vault_name, cx);
            }
            PaletteAction::LockActiveVault => {
                self.lock_active_vault(cx);
            }
            PaletteAction::UnlockActiveVault => {
                let vid = self.active_vault_id.clone();
                let vname = self.active_vault.clone();
                self.open_unlock_vault_modal(vid, vname, cx);
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn command_palette_only_offers_actions_for_the_current_context() {
        let hosts = PaletteContext {
            vault_unlocked: true,
            ..Default::default()
        };
        assert!(!hosts.allows(&PaletteAction::ToggleBroadcastInput));
        assert!(!hosts.allows(&PaletteAction::SplitVertical));
        assert!(!hosts.allows(&PaletteAction::SaveCurrentLayoutAsWorkspace));
        assert!(!hosts.allows(&PaletteAction::CloseActiveTab));
        assert!(!hosts.allows(&PaletteAction::OpenSnippetsDrawer));
        assert!(hosts.allows(&PaletteAction::QuickConnect));
        assert!(hosts.allows(&PaletteAction::AddNewSnippet));
        assert!(hosts.allows(&PaletteAction::LoadWorkspace {
            workspace_id: 42,
            workspace_name: "Lab".to_owned(),
        }));

        let remote_desktop = PaletteContext {
            active_tab: true,
            ..hosts
        };
        assert!(remote_desktop.allows(&PaletteAction::CloseActiveTab));
        assert!(!remote_desktop.allows(&PaletteAction::SplitHorizontal));
        let single = PaletteContext {
            terminal: true,
            can_split: true,
            can_run_snippet: true,
            ..remote_desktop
        };
        assert!(single.allows(&PaletteAction::OpenSnippetsDrawer));
        assert!(single.allows(&PaletteAction::SplitHorizontal));
        assert!(!single.allows(&PaletteAction::ToggleBroadcastInput));
        let split = PaletteContext {
            can_broadcast: true,
            can_save_workspace: true,
            ..single
        };
        assert!(split.allows(&PaletteAction::ToggleBroadcastInput));
        assert!(split.allows(&PaletteAction::SaveCurrentLayoutAsWorkspace));
    }
}
