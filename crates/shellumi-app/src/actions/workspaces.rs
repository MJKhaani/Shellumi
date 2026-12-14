//! Workspaces actions.
use super::terminal::TerminalLaunch;
use super::*;
use crate::terminal_resources::MonitorSocket;
use shellumi_core::{connection::ConnectionPlan, workspace::WorkspaceSplitTree};

struct WorkspaceLaunch {
    launch: TerminalLaunch,
    adjunct: Option<(ConnectionPlan, Option<MonitorSocket>)>,
    vault_password_launch: Option<ScopedWorkspacePassword>,
}

enum ScopedWorkspacePassword {
    Ssh {
        host_id: i64,
    },
    Mosh {
        host_id: i64,
        plan: Box<ConnectionPlan>,
        config: MoshConfig,
    },
    Sftp {
        host_id: i64,
        plan: Box<ConnectionPlan>,
    },
}

enum PreparedWorkspacePane {
    VaultPassword(ScopedWorkspacePassword),
    Command(TerminalCommand),
    Serial(SerialConfig),
    SavedSsh {
        host_id: i64,
        plan: Box<shellumi_core::connection::ConnectionPlan>,
    },
}

const WORKSPACE_SSH_CHECK_LIMIT: usize = 4;
const WORKSPACE_LOADING: &str = "Loading workspace…";
const WORKSPACE_CHECKING_SSH: &str = "Checking workspace SSH hosts…";

enum RunningWorkspacePane {
    VaultPassword(ScopedWorkspacePassword),
    Launch(TerminalLaunch),
    SavedSsh {
        host_id: i64,
        check: Box<gpui::Task<Result<crate::connection::SavedSshPrecheck, String>>>,
    },
}

// Keep legacy records in the vault and backups, but only offer multi-pane
// arrangements in desktop navigation.
fn desktop_workspace_inventory(
    workspaces: &[SavedWorkspace],
) -> impl Iterator<Item = &SavedWorkspace> {
    workspaces
        .iter()
        .filter(|workspace| workspace.sessions.len() >= 2)
}

impl Shellumi {
    pub(crate) fn desktop_workspaces(&self) -> impl Iterator<Item = &SavedWorkspace> {
        desktop_workspace_inventory(&self.workspaces)
    }

    pub(crate) fn load_workspaces(&mut self, cx: &mut Context<Self>) {
        let Some(path) = self.active_vault_db_path() else {
            return;
        };
        let active_vault_id = self.active_vault_id.clone();
        let active_vault_id_task = active_vault_id.clone();
        let gen = self.vault_load_generation;
        let vault_key = self.active_vault_key();
        let task = cx.background_executor().spawn(async move {
            let runtime = tokio::runtime::Builder::new_current_thread()
                .build()
                .map_err(|e| e.to_string())?;
            runtime.block_on(async {
                let mut store = HostStore::open_with_key(&path, vault_key.as_ref())
                    .await
                    .map_err(|e| e.to_string())?;
                if let Ok(vid) = shellumi_core::VaultId::new(&active_vault_id_task) {
                    store.set_vault_id(vid);
                }
                store.list_workspaces().await.map_err(|e| e.to_string())
            })
        });
        cx.spawn(async move |app, cx| {
            let result = task.await;
            let _ = app.update(cx, |app, cx| {
                if app.active_vault_id == active_vault_id && app.vault_load_generation == gen {
                    if let Ok(workspaces) = result {
                        app.workspaces = workspaces;
                        cx.notify();
                    }
                }
            });
        })
        .detach();
    }

    /// Capture the current tab as an editable named workspace draft. No
    /// database write happens until the user presses Save in the inspector.
    pub(crate) fn save_current_layout_as_workspace(&mut self, cx: &mut Context<Self>) {
        if self.inspector_coordinator.is_dirty() {
            self.desktop.message =
                Some("Finish the current inspector draft before saving a workspace.".into());
            cx.notify();
            return;
        }
        let Some(tab) = self.active_tab_idx.and_then(|index| self.tabs.get(index)) else {
            return;
        };
        if tab.panes.len() < 2 {
            self.desktop.message = Some(
                "Split the terminal into at least two panes before saving a workspace.".into(),
            );
            cx.notify();
            return;
        }
        if self.active_vault_db_path().is_none() {
            self.desktop.message =
                Some("Unlock the active vault before saving a workspace.".into());
            cx.notify();
            return;
        }
        let mut sessions = Vec::new();
        for (index, pane) in tab.panes.iter().enumerate() {
            if pane.vault_id != self.active_vault_id {
                self.desktop.message = Some("Cannot save panes from another vault.".into());
                cx.notify();
                return;
            }
            let kind = match pane.kind {
                SessionKind::Ssh => WorkspaceSessionKind::Ssh,
                SessionKind::Mosh => WorkspaceSessionKind::Mosh,
                SessionKind::Telnet => WorkspaceSessionKind::Telnet,
                SessionKind::Serial => WorkspaceSessionKind::Serial,
                SessionKind::Local => WorkspaceSessionKind::Local,
                _ => {
                    self.desktop.message =
                        Some("Only terminal sessions can be saved as a new workspace.".into());
                    cx.notify();
                    return;
                }
            };
            let mut session = WorkspaceSession::new(pane.name.clone(), kind, index)
                .with_broadcast_excluded(self.broadcast_manager.is_pane_excluded(pane.id));
            if kind != WorkspaceSessionKind::Local {
                let host = match &self.hosts {
                    HostState::Loaded(hosts) => pane
                        .host_id
                        .and_then(|id| hosts.iter().find(|host| host.id == id)),
                    _ => None,
                };
                let Some(host) = host else {
                    self.desktop.message = Some(
                        "Save each remote connection as a host before capturing its workspace."
                            .into(),
                    );
                    cx.notify();
                    return;
                };
                if !workspace_protocol_matches(kind, host.protocol()) {
                    self.desktop.message = Some(
                        "A pane's saved host protocol changed; reconnect before saving.".into(),
                    );
                    cx.notify();
                    return;
                }
                session = session
                    .with_host(host.id)
                    .with_destination(host.destination.clone());
            }
            sessions.push(session);
        }
        let ids: Vec<_> = tab.panes.iter().map(|pane| pane.id).collect();
        let layout = if tab.split == Some(SplitDirection::Grid) {
            Ok(WorkspaceLayout::DualGrid.as_str().to_string())
        } else if let Some(tree) = &tab.layout_tree {
            capture_split_tree(tree, &ids).and_then(|tree| tree.encode(ids.len()))
        } else {
            SplitNode::from_panes(&ids, tab.split)
                .ok_or_else(|| "No terminal panes to save.".to_string())
                .and_then(|tree| capture_split_tree(&tree, &ids))
                .and_then(|tree| tree.encode(ids.len()))
        };
        let layout = match layout {
            Ok(layout) => layout,
            Err(error) => {
                self.desktop.message = Some(error);
                cx.notify();
                return;
            }
        };
        let default_name = format!("{} Workspace", tab.name);
        self.open_captured_workspace_draft(default_name, layout, sessions, cx);
    }

    pub(crate) fn load_workspace(
        &mut self,
        workspace_id: i64,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        let Some(mut ws) = self
            .desktop_workspaces()
            .find(|w| w.id == workspace_id)
            .cloned()
        else {
            return;
        };
        let Some(database) = self.active_vault_db_path() else {
            return;
        };
        match WorkspaceSplitTree::decode(&ws.layout, ws.sessions.len()) {
            Ok(Some(_)) => {
                ws.sessions.sort_by_key(|session| session.pane_index);
                if ws
                    .sessions
                    .iter()
                    .enumerate()
                    .any(|(index, session)| session.pane_index != index)
                {
                    self.desktop.message = Some("Workspace pane indices are invalid.".into());
                    cx.notify();
                    return;
                }
            }
            Ok(None) => {}
            Err(error) => {
                self.desktop.message = Some(error);
                cx.notify();
                return;
            }
        }
        // Save the page at invocation, not after async SSH checks and prompts.
        let origin = crate::SessionTabOrigin::capture(self.page, self.active_tab_idx);
        let scope = self.current_vault_scope();
        let active_vault_id = self.active_vault_id.clone();
        let active_key = self.active_vault_key();
        let prepared = ws.clone();
        let local_shell =
            TerminalCommand::configured_local_shell(&self.desktop.preferences.local_shell);
        let handle = window.window_handle();
        let allow_legacy = self.desktop.preferences.allow_legacy_ssh_algorithms;
        let mut ssh_ops = std::collections::BTreeMap::new();
        for host_id in ws.sessions.iter().filter_map(|session| {
            matches!(
                session.kind,
                WorkspaceSessionKind::Ssh | WorkspaceSessionKind::Mosh | WorkspaceSessionKind::Sftp
            )
            .then_some(session.host_id)
            .flatten()
        }) {
            ssh_ops
                .entry(host_id)
                .or_insert_with(|| self.register_connection_op(host_id, window, None, None, 0));
        }
        self.desktop.message = Some(WORKSPACE_LOADING.into());
        cx.notify();
        let supported_legacy = std::sync::Arc::new(std::sync::OnceLock::new());
        let manual_options = supported_legacy.clone();
        let launch_started = std::time::Instant::now();
        let task = cx.background_executor().spawn(async move {
            let runtime = tokio::runtime::Builder::new_current_thread()
                .build()
                .map_err(|e| e.to_string())?;
            runtime.block_on(async move {
                let mut store = HostStore::open_with_key(&database, active_key.as_ref())
                    .await
                    .map_err(|error| error.to_string())?;
                store.set_vault_id(
                    shellumi_core::VaultId::new(&active_vault_id)
                        .map_err(|error| error.to_string())?,
                );
                let hosts = store.list().await.map_err(|error| error.to_string())?;
                let mut panes = Vec::with_capacity(prepared.sessions.len());
                for session in &prepared.sessions {
                    if session.kind == WorkspaceSessionKind::Local {
                        panes.push(PreparedWorkspacePane::Command(local_shell.clone()));
                        continue;
                    }
                    if session.kind == WorkspaceSessionKind::Vnc
                        || session.kind == WorkspaceSessionKind::Rdp
                    {
                        panes.push(PreparedWorkspacePane::Command(TerminalCommand::new("")));
                        continue;
                    }
                    let host = if let Some(id) = session.host_id {
                        let host = hosts
                            .iter()
                            .find(|host| host.id == id)
                            .ok_or("A saved workspace host no longer exists.")?;
                        if !workspace_protocol_matches(session.kind, host.protocol()) {
                            return Err(
                                "A saved workspace host changed protocol. Edit the workspace."
                                    .into(),
                            );
                        }
                        Some(host)
                    } else {
                        None
                    };
                    if session.kind == WorkspaceSessionKind::Telnet {
                        let host = host.ok_or("Telnet workspace session requires a saved host.")?;
                        let config = host
                            .protocol_config
                            .as_deref()
                            .and_then(|json| serde_json::from_str::<TelnetConfig>(json).ok())
                            .unwrap_or_else(|| {
                                TelnetConfig::new(
                                    host.destination.host(),
                                    host.destination.port().get(),
                                )
                                .unwrap_or_default()
                            });
                        panes.push(PreparedWorkspacePane::Command(
                            TerminalCommand::new("telnet").args(config.build_arguments()),
                        ));
                        continue;
                    }
                    if session.kind == WorkspaceSessionKind::Serial {
                        let host = host.ok_or("Serial workspace session requires a saved host.")?;
                        let config = SerialConfig::from_saved_config(
                            host.protocol_config.as_deref(),
                            host.destination.host(),
                        )
                        .map_err(|error| format!("A saved serial profile is invalid: {error}"))?;
                        panes.push(PreparedWorkspacePane::Serial(config));
                        continue;
                    }
                    let mut plan = if let Some(host) = host {
                        shellumi_storage::desktop::resolve_ssh_for_saved_host(
                            &store,
                            host,
                            active_key.as_ref(),
                        )
                        .await?
                    } else {
                        shellumi_core::connection::ConnectionPlan::new(
                            session
                                .destination
                                .clone()
                                .ok_or("Workspace session has no destination.")?,
                            None,
                            None,
                        )?
                    };
                    if session.kind == WorkspaceSessionKind::Mosh {
                        let host = host.ok_or("Mosh workspace session requires a saved host.")?;
                        let config = host
                            .protocol_config
                            .as_deref()
                            .and_then(|json| serde_json::from_str::<MoshConfig>(json).ok())
                            .unwrap_or_default();
                        if plan.uses_vault_password() {
                            panes.push(PreparedWorkspacePane::VaultPassword(
                                ScopedWorkspacePassword::Mosh {
                                    host_id: host.id,
                                    plan: Box::new(plan),
                                    config,
                                },
                            ));
                            continue;
                        }
                        panes.push(PreparedWorkspacePane::Command(
                            super::terminal::build_mosh_terminal_command(&plan, &config, |plan| {
                                crate::askpass::environment(plan).map_err(|error| error.to_string())
                            })?,
                        ));
                        continue;
                    }
                    if let Some(host_id) = session
                        .host_id
                        .filter(|_| session.kind == WorkspaceSessionKind::Ssh)
                    {
                        panes.push(PreparedWorkspacePane::SavedSsh {
                            host_id,
                            plan: Box::new(plan),
                        });
                        continue;
                    }
                    // Destination-only SSH panes carry no saved credentials.
                    // Preserve OpenSSH's terminal trust prompt, but honor the
                    // same explicit device-wide legacy option as saved hosts.
                    if allow_legacy && session.kind == WorkspaceSessionKind::Ssh {
                        shellumi_core::connection::append_legacy_ssh_options(
                            &mut plan.ssh_arguments,
                            manual_options.get_or_init(
                                shellumi_core::connection::supported_legacy_ssh_options,
                            ),
                        );
                    }
                    let (program, args) = if session.kind == WorkspaceSessionKind::Sftp {
                        ("sftp", plan.sftp_arguments.clone())
                    } else {
                        ("ssh", plan.ssh_arguments.clone())
                    };
                    if session.kind == WorkspaceSessionKind::Sftp && plan.uses_vault_password() {
                        panes.push(PreparedWorkspacePane::VaultPassword(
                            ScopedWorkspacePassword::Sftp {
                                host_id: session
                                    .host_id
                                    .ok_or("The workspace SFTP password requires a saved host.")?,
                                plan: Box::new(plan),
                            },
                        ));
                        continue;
                    }
                    panes.push(PreparedWorkspacePane::Command(askpass::command(
                        program, args, &plan,
                    )?));
                }
                Ok::<_, String>(panes)
            })
        });
        cx.spawn(async move |app, cx| {
            let result = async {
                let panes = task.await?;
                let count = panes
                    .iter()
                    .filter(|pane| matches!(pane, PreparedWorkspacePane::SavedSsh { .. }))
                    .count();
                tracing::debug!(
                    pane_count = panes.len(),
                    saved_ssh_count = count,
                    elapsed_ms = launch_started.elapsed().as_millis() as u64,
                    "Resolved workspace session plans"
                );
                if count > 0 {
                    let current = app
                        .update(cx, |app, cx| {
                            if app.current_vault_scope() != scope {
                                return false;
                            }
                            if app.desktop.message.as_deref() == Some(WORKSPACE_LOADING) {
                                app.desktop.message = Some(WORKSPACE_CHECKING_SSH.into());
                                cx.notify();
                            }
                            true
                        })
                        .unwrap_or(false);
                    if !current {
                        return Err(crate::connection::CANCELED.into());
                    }
                }
                let mut commands = Vec::with_capacity(panes.len());
                let mut remaining = panes.into_iter();
                loop {
                    // Start up to four credential-free checks before waiting on
                    // any. Keep prompt delivery in the saved pane order.
                    let mut running = Vec::new();
                    for pane in remaining.by_ref().take(WORKSPACE_SSH_CHECK_LIMIT) {
                        running.push(match pane {
                            PreparedWorkspacePane::VaultPassword(password) => {
                                RunningWorkspacePane::VaultPassword(password)
                            }
                            PreparedWorkspacePane::Command(command) => {
                                RunningWorkspacePane::Launch(command.into())
                            }
                            PreparedWorkspacePane::Serial(config) => {
                                RunningWorkspacePane::Launch(TerminalLaunch::Serial(config))
                            }
                            PreparedWorkspacePane::SavedSsh { host_id, plan } => {
                                let op = ssh_ops
                                    .get(&host_id)
                                    .ok_or("Missing saved SSH connection scope.")?;
                                if !crate::connection::saved_ssh_prompt_current(
                                    &handle, &app, op, cx,
                                ) {
                                    return Err(crate::connection::CANCELED.into());
                                }
                                let options = supported_legacy.clone();
                                let check = cx.background_executor().spawn(async move {
                                    crate::connection::precheck_workspace_ssh_plan(
                                        *plan,
                                        allow_legacy,
                                        &options,
                                    )
                                });
                                RunningWorkspacePane::SavedSsh {
                                    host_id,
                                    check: Box::new(check),
                                }
                            }
                        });
                    }
                    if running.is_empty() {
                        break;
                    }
                    for pane in running {
                        match pane {
                            RunningWorkspacePane::VaultPassword(launch) => {
                                commands.push(WorkspaceLaunch {
                                    launch: TerminalCommand::new("").into(),
                                    adjunct: None,
                                    vault_password_launch: Some(launch),
                                })
                            }
                            RunningWorkspacePane::Launch(launch) => {
                                commands.push(WorkspaceLaunch {
                                    launch,
                                    adjunct: None,
                                    vault_password_launch: None,
                                })
                            }
                            RunningWorkspacePane::SavedSsh { host_id, check } => {
                                let op = ssh_ops
                                    .get(&host_id)
                                    .ok_or("Missing saved SSH connection scope.")?;
                                let prechecked = (*check).await?;
                                if !crate::connection::saved_ssh_prompt_current(
                                    &handle, &app, op, cx,
                                ) {
                                    return Err(crate::connection::CANCELED.into());
                                }
                                let plan = crate::connection::approve_saved_ssh_plan(
                                    prechecked, &handle, &app, op, cx,
                                )
                                .await?;
                                if plan.uses_vault_password() {
                                    let socket = MonitorSocket::prepare(&plan);
                                    commands.push(WorkspaceLaunch {
                                        launch: TerminalCommand::new("").into(),
                                        adjunct: Some((plan, socket)),
                                        vault_password_launch: Some(ScopedWorkspacePassword::Ssh {
                                            host_id,
                                        }),
                                    });
                                    continue;
                                }
                                let launch = cx
                                    .background_executor()
                                    .spawn(async move {
                                        let socket = MonitorSocket::prepare(&plan);
                                        let mut args = plan.ssh_arguments.clone();
                                        if let Some(socket) = &socket {
                                            socket.foreground_args(&mut args);
                                        }
                                        let launch = askpass::command("ssh", args, &plan)?.into();
                                        Ok::<_, String>(WorkspaceLaunch {
                                            launch,
                                            adjunct: Some((plan, socket)),
                                            vault_password_launch: None,
                                        })
                                    })
                                    .await?;
                                commands.push(launch);
                            }
                        }
                    }
                }
                tracing::debug!(
                    pane_count = commands.len(),
                    elapsed_ms = launch_started.elapsed().as_millis() as u64,
                    "Workspace checks completed"
                );
                Ok::<_, String>(commands)
            }
            .await;
            let _ = handle.update(cx, |_, window, cx| {
                let _ = app.update(cx, |app, cx| {
                    let mut ssh_ops_current = true;
                    for op in ssh_ops.values() {
                        if let Err(reason) = app.authorize_and_consume_connection_op(
                            op,
                            Some(window.window_handle().window_id()),
                        ) {
                            tracing::warn!(%reason, "Discarded stale saved SSH pane launch");
                            ssh_ops_current = false;
                        }
                    }
                    if app.current_vault_scope() != scope || !ssh_ops_current {
                        tracing::warn!("Discarded stale workspace launch");
                        return;
                    }
                    let result = result.and_then(|mut commands| {
                        for pane in &mut commands {
                            if let Some(password) = pane.vault_password_launch.take() {
                                let (host_id, (command, handoff)) = match password {
                                    ScopedWorkspacePassword::Ssh { host_id } => {
                                        let (plan, socket) = pane
                                            .adjunct
                                            .as_ref()
                                            .ok_or("Missing SSH launch plan.")?;
                                        let mut args = plan.ssh_arguments.clone();
                                        if let Some(socket) = socket {
                                            socket.foreground_args(&mut args);
                                        }
                                        (host_id, askpass::authorized_foreground_ssh(args, plan)?)
                                    }
                                    ScopedWorkspacePassword::Mosh {
                                        host_id,
                                        plan,
                                        config,
                                    } => (
                                        host_id,
                                        super::terminal::prepare_mosh_terminal_command(
                                            &plan, &config,
                                        )?,
                                    ),
                                    ScopedWorkspacePassword::Sftp { host_id, plan } => {
                                        let command = TerminalCommand::new("sftp")
                                            .args(plan.sftp_arguments.clone());
                                        (
                                            host_id,
                                            askpass::process_credentials(&plan)?.attach(command),
                                        )
                                    }
                                };
                                let op = ssh_ops
                                    .get(&host_id)
                                    .ok_or("Missing saved SSH connection scope.")?;
                                if let Some(handoff) = handoff {
                                    app.connection_ops.track_ssh_password_handoff(op, handoff)?;
                                }
                                pane.launch = command.into();
                            }
                        }
                        Ok(commands)
                    });
                    match result {
                        Ok(commands) => {
                            app.desktop.message = None;
                            app.start_workspace(ws, commands, origin, window, cx);
                        }
                        Err(error) => {
                            app.desktop.message =
                                Some(format!("Workspace could not start: {error}"));
                            cx.notify();
                        }
                    }
                });
            });
        })
        .detach();
    }

    fn start_workspace(
        &mut self,
        ws: SavedWorkspace,
        commands: Vec<WorkspaceLaunch>,
        origin: crate::SessionTabOrigin,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        if ws.sessions.len() != commands.len() {
            tracing::warn!(
                workspace_id = ws.id,
                "Workspace pane launch plan does not match"
            );
            self.desktop.message =
                Some("The workspace pane plan changed. Reopen the workspace.".into());
            cx.notify();
            return;
        }
        if ws.sessions.iter().any(|session| {
            session.kind != WorkspaceSessionKind::Local && session.destination.is_none()
        }) {
            self.desktop.message = Some("This workspace has a remote session without a destination. Edit the workspace and select its hosts again.".into());
            cx.notify();
            return;
        }
        let saved_tree = match WorkspaceSplitTree::decode(&ws.layout, ws.sessions.len()) {
            Ok(tree) => tree,
            Err(error) => {
                self.desktop.message = Some(error);
                cx.notify();
                return;
            }
        };
        if !self.prepare_new_session_view(cx) {
            return;
        }
        let tab_id = self.next_tab_id.wrapping_add(1);
        self.next_tab_id = tab_id;

        let mut panes = Vec::new();
        let session_specs = ws.sessions.clone();

        let mut events_to_bind = Vec::new();
        let mut first_rd_state = None;

        self.broadcast_manager = BroadcastManager::new(session_specs.len());

        for (sess, launch) in session_specs.iter().zip(commands) {
            let pane_id = self.next_tab_id.wrapping_add(1);
            self.next_tab_id = pane_id;

            let rd_proto = match sess.kind {
                WorkspaceSessionKind::Vnc => Some(RemoteDesktopProtocol::Vnc),
                WorkspaceSessionKind::Rdp => Some(RemoteDesktopProtocol::Rdp),
                _ => None,
            };

            let kind = match sess.kind {
                WorkspaceSessionKind::Local => SessionKind::Local,
                WorkspaceSessionKind::Ssh => SessionKind::Ssh,
                WorkspaceSessionKind::Mosh => SessionKind::Mosh,
                WorkspaceSessionKind::Telnet => SessionKind::Telnet,
                WorkspaceSessionKind::Serial => SessionKind::Serial,
                WorkspaceSessionKind::Sftp => SessionKind::Sftp,
                WorkspaceSessionKind::Vnc | WorkspaceSessionKind::Rdp => SessionKind::RemoteDesktop,
            };

            let snippet_context = launch.launch.snippet_context(kind);
            let (session, serial_connection) = if matches!(
                sess.kind,
                WorkspaceSessionKind::Local
                    | WorkspaceSessionKind::Ssh
                    | WorkspaceSessionKind::Mosh
                    | WorkspaceSessionKind::Telnet
                    | WorkspaceSessionKind::Serial
                    | WorkspaceSessionKind::Sftp
            ) {
                let (session, serial) = launch.launch.start();
                (Some(session), serial)
            } else {
                (None, None)
            };
            let events = session.as_ref().map(|s| s.events.clone());

            if let Some(proto) = rd_proto {
                let matched_host = match &self.hosts {
                    HostState::Loaded(hosts) => hosts.iter().find(|h| {
                        sess.host_id.map(|id| h.id == id).unwrap_or(false)
                            || sess
                                .destination
                                .as_ref()
                                .map(|d| &h.destination == d)
                                .unwrap_or(false)
                            || h.name == sess.name
                    }),
                    _ => None,
                };

                let (target, width, height, color_depth, view_only, username, domain, tls_strict) =
                    if let Some(host) = matched_host {
                        match proto {
                            RemoteDesktopProtocol::Vnc => {
                                let cfg = host.vnc_config().unwrap_or_default();
                                (
                                    format!("{}:{}", cfg.host, cfg.port),
                                    cfg.width as u32,
                                    cfg.height as u32,
                                    cfg.color_depth,
                                    cfg.view_only,
                                    None,
                                    None,
                                    true,
                                )
                            }
                            RemoteDesktopProtocol::Rdp => {
                                let cfg = host.rdp_config().unwrap_or_default();
                                (
                                    format!("{}:{}", cfg.host, cfg.port),
                                    cfg.screen_width as u32,
                                    cfg.screen_height as u32,
                                    cfg.color_depth,
                                    cfg.view_only,
                                    cfg.username.or_else(|| {
                                        if host.destination.username().is_empty() {
                                            None
                                        } else {
                                            Some(host.destination.username().to_string())
                                        }
                                    }),
                                    cfg.domain,
                                    cfg.tls_strict,
                                )
                            }
                        }
                    } else if let Some(dest) = &sess.destination {
                        (
                            format!("{}:{}", dest.host(), dest.port().get()),
                            1920,
                            1080,
                            32,
                            false,
                            if dest.username().is_empty() {
                                None
                            } else {
                                Some(dest.username().to_string())
                            },
                            None,
                            true,
                        )
                    } else {
                        (sess.name.clone(), 1920, 1080, 32, false, None, None, true)
                    };

                let username_input = cx.new(|cx| {
                    TextInput::new(
                        cx,
                        username.as_deref().unwrap_or(""),
                        match proto {
                            RemoteDesktopProtocol::Vnc => "Username (e.g. macOS user account)",
                            RemoteDesktopProtocol::Rdp => "Username (e.g. Administrator)",
                        },
                    )
                });
                let domain_input = cx.new(|cx| {
                    TextInput::new(cx, domain.as_deref().unwrap_or(""), "Domain (optional)")
                });
                let password_input = cx.new(|cx| TextInput::new(cx, "", "Password…").masked());
                let rd = RemoteDesktopState {
                    host_name: sess.name.clone(),
                    target,
                    protocol: proto,
                    status: RemoteDesktopStatus::NotConnected,
                    status_message: Some(format!(
                        "Restored session to {} via {}",
                        sess.name,
                        match proto {
                            RemoteDesktopProtocol::Vnc => "RFB / VNC",
                            RemoteDesktopProtocol::Rdp => "RDP",
                        }
                    )),
                    width,
                    height,
                    view_only,
                    scale_mode: RemoteDesktopScaleMode::Fit,
                    color_depth,
                    fps: None,
                    latency_ms: None,
                    clipboard_text: None,
                    clipboard_enabled: true,
                    error: None,
                    last_action_note: None,
                    framebuffer: None,
                    render_image: None,
                    ui_handle: None,
                    metrics: shellumi_remote_desktop::SessionMetrics::new(),
                    username,
                    password: None,
                    domain,
                    tls_strict,
                    tools_tab: None,
                    username_input: Some(username_input),
                    domain_input: Some(domain_input),
                    password_input: Some(password_input),
                    enable_audio: match proto {
                        RemoteDesktopProtocol::Vnc => false,
                        RemoteDesktopProtocol::Rdp => true,
                    },
                    audio_muted: false,
                    audio_volume: 100,
                    audio_active: false,
                    audio_format: None,
                    audio_sample_rate: 44100,
                    audio_channels: 2,
                    audio_bytes_received: 0,
                    enable_microphone: match proto {
                        RemoteDesktopProtocol::Vnc => false,
                        RemoteDesktopProtocol::Rdp => true,
                    },
                    mic_muted: false,
                    mic_volume: 100,
                    mic_active: false,
                    mic_format: None,
                    mic_sample_rate: 44100,
                    mic_channels: 2,
                    mic_bytes_sent: 0,
                    mic_packets_sent: 0,
                    display_control_ready: false,
                    max_monitor_area: None,
                    connection_generation: 0,
                    dynamic_resize_enabled: matches!(proto, RemoteDesktopProtocol::Rdp),
                    shared_folder: None,
                    drive_name: None,
                    drive_mounted: false,
                    drive_bytes_read: 0,
                    drive_bytes_written: 0,
                    drive_operations_count: 0,
                };
                if first_rd_state.is_none() {
                    first_rd_state = Some(rd);
                }
            }

            let search_input = cx.new(|cx| TextInput::new(cx, "", "Search output…"));
            let pane = TerminalPane {
                id: pane_id,
                name: sess.name.clone(),
                kind,
                scroll: gpui::ScrollHandle::new(),
                terminal: {
                    let mut terminal = Terminal::new(24, 80);
                    terminal.set_scrollback_limit(self.desktop.preferences.scrollback_lines);
                    terminal
                },
                session,
                serial_connection,
                imported_ssh_key: None,
                security_key_enrollment: false,
                message: None,
                search_open: false,
                search_input,
                search_query: String::new(),
                search_matches: Vec::new(),
                current_match_idx: None,
                search_case_sensitive: false,
                search_regex: false,
                search_error: None,
                session_uuid: uuid::Uuid::new_v4().to_string(),
                session_generation: 1,
                snippet_context,
                vault_id: self.active_vault_id.clone(),
                host_id: sess.host_id,
                recording_id: None,
                recording_started_at: None,
                recording_durable_seq: 0,
                recording_flush_generation: 0,
                recording_state: shellumi_core::RecordingLifecycleState::Idle,
                focus_handle: cx.focus_handle(),
                bell_flash_until: None,
                has_unread_bell: false,
                selection: None,
                viewport_geometry: None,
                pressed_mouse_button: None,
                is_selecting: false,
            };

            if sess.excluded_from_broadcast {
                self.broadcast_manager.exclude_pane(pane_id);
            }
            if let Some((plan, socket)) = launch.adjunct {
                let saved = match &self.hosts {
                    HostState::Loaded(hosts) => hosts
                        .iter()
                        .find(|host| Some(host.id) == sess.host_id)
                        .cloned(),
                    _ => None,
                };
                if let Some(saved) = saved {
                    self.register_terminal_resource_plan(pane_id, &plan, &saved, socket);
                }
            }
            panes.push(pane);
            if let Some(events) = events {
                events_to_bind.push((pane_id, events));
            }
        }

        let split = match WorkspaceLayout::parse(&ws.layout).unwrap_or(WorkspaceLayout::Single) {
            WorkspaceLayout::SplitVertical => Some(SplitDirection::Vertical),
            WorkspaceLayout::SplitHorizontal => Some(SplitDirection::Horizontal),
            WorkspaceLayout::DualGrid => Some(SplitDirection::Grid),
            WorkspaceLayout::Single => None,
        };

        let pane_ids: Vec<u64> = panes.iter().map(|p| p.id).collect();
        let split = if saved_tree.is_some() { None } else { split };
        let layout_tree = saved_tree
            .as_ref()
            .map(|tree| restore_split_tree(tree, &pane_ids))
            .or_else(|| SplitNode::from_panes(&pane_ids, split));
        let tab = SessionTab {
            id: tab_id,
            name: ws.name,
            kind: panes.first().map(|p| p.kind).unwrap_or(SessionKind::Local),
            origin,
            panes,
            active_pane_idx: 0,
            split,
            layout_tree,
            sftp_state: None,
            remote_desktop_state: first_rd_state,
            multiplayer: None,
            collab_state: None,
            winrm: None,
        };

        self.tabs.push(tab);
        self.page = None;
        self.active_tab_idx = Some(self.tabs.len() - 1);

        window.focus(&self.focus);
        cx.notify();

        for (pane_id, events) in events_to_bind {
            self.bind_pane_events(tab_id, pane_id, events, cx);
        }
    }
}

pub(crate) fn workspace_protocol_matches(
    kind: WorkspaceSessionKind,
    protocol: ConnectionProtocol,
) -> bool {
    matches!(
        (kind, protocol),
        (
            WorkspaceSessionKind::Ssh | WorkspaceSessionKind::Sftp,
            ConnectionProtocol::Ssh
        ) | (WorkspaceSessionKind::Mosh, ConnectionProtocol::Mosh)
            | (WorkspaceSessionKind::Telnet, ConnectionProtocol::Telnet)
            | (WorkspaceSessionKind::Serial, ConnectionProtocol::Serial)
            | (WorkspaceSessionKind::Local, ConnectionProtocol::Local)
            | (WorkspaceSessionKind::Rdp, ConnectionProtocol::Rdp)
            | (WorkspaceSessionKind::Vnc, ConnectionProtocol::Vnc)
    )
}

pub(crate) fn capture_split_tree(
    tree: &SplitNode,
    pane_ids: &[u64],
) -> Result<WorkspaceSplitTree, String> {
    match tree {
        SplitNode::Leaf(id) => {
            let index = pane_ids
                .iter()
                .position(|pane_id| pane_id == id)
                .ok_or("Split tree references a missing pane.")?;
            Ok(WorkspaceSplitTree::Pane { index })
        }
        SplitNode::Split {
            direction,
            ratio,
            first,
            second,
        } => {
            if *direction == SplitDirection::Grid {
                return Err("Unsupported nested grid split.".into());
            }
            Ok(WorkspaceSplitTree::Split {
                vertical: *direction == SplitDirection::Vertical,
                ratio: *ratio,
                first: Box::new(capture_split_tree(first, pane_ids)?),
                second: Box::new(capture_split_tree(second, pane_ids)?),
            })
        }
    }
}

/// The portable tree is validated against pane count before any sessions start.
fn restore_split_tree(tree: &WorkspaceSplitTree, pane_ids: &[u64]) -> SplitNode {
    match tree {
        WorkspaceSplitTree::Pane { index } => SplitNode::Leaf(pane_ids[*index]),
        WorkspaceSplitTree::Split {
            vertical,
            ratio,
            first,
            second,
        } => SplitNode::Split {
            direction: if *vertical {
                SplitDirection::Vertical
            } else {
                SplitDirection::Horizontal
            },
            ratio: *ratio,
            first: Box::new(restore_split_tree(first, pane_ids)),
            second: Box::new(restore_split_tree(second, pane_ids)),
        },
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn desktop_inventory_hides_single_pane_without_deleting_it() {
        let saved: Vec<_> = (0..=3)
            .map(|count| SavedWorkspace {
                id: count as i64,
                name: format!("Workspace {count}"),
                description: None,
                layout: "vertical".to_owned(),
                sessions: (0..count)
                    .map(|index| WorkspaceSession::new("Pane", WorkspaceSessionKind::Local, index))
                    .collect(),
                tags: Vec::new(),
                created_at: String::new(),
                updated_at: String::new(),
            })
            .collect();
        let visible_ids: Vec<_> = desktop_workspace_inventory(&saved).map(|w| w.id).collect();
        assert_eq!(visible_ids, [2, 3]);
        assert_eq!(saved[1].sessions.len(), 1);
    }

    #[test]
    fn captured_three_pane_nested_layout_reopens_with_new_pane_ids() {
        fn layout(panes: [u64; 3]) -> SplitNode {
            SplitNode::Split {
                direction: SplitDirection::Horizontal,
                ratio: 0.62,
                first: Box::new(SplitNode::Leaf(panes[0])),
                second: Box::new(SplitNode::Split {
                    direction: SplitDirection::Vertical,
                    ratio: 0.44,
                    first: Box::new(SplitNode::Leaf(panes[1])),
                    second: Box::new(SplitNode::Leaf(panes[2])),
                }),
            }
        }
        let original_ids = [84, 23, 109];
        let saved = capture_split_tree(&layout(original_ids), &original_ids)
            .unwrap()
            .encode(original_ids.len())
            .unwrap();
        let tree = WorkspaceSplitTree::decode(&saved, 3).unwrap().unwrap();
        assert_eq!(restore_split_tree(&tree, &[2, 19, 14]), layout([2, 19, 14]));
    }
}
