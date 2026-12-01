//! Workspaces actions.
use super::*;

impl Shellumi {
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

    pub(crate) fn save_current_layout_as_workspace(&mut self, cx: &mut Context<Self>) {
        let Some(active_idx) = self.active_tab_idx else {
            return;
        };
        let Some(tab) = self.tabs.get(active_idx) else {
            return;
        };
        let Some(path) = self.active_vault_db_path() else {
            return;
        };
        let vault_key = self.active_vault_key();
        if tab.panes.iter().any(|pane| {
            pane.vault_id != self.active_vault_id
                || !matches!(pane.kind, SessionKind::Ssh | SessionKind::Local)
        }) {
            self.desktop.message = Some(
                "Workspaces currently support SSH and local terminal panes in the active vault.".into(),
            );
            cx.notify();
            return;
        }

        let layout = match tab.split {
            Some(SplitDirection::Vertical) => WorkspaceLayout::SplitVertical,
            Some(SplitDirection::Horizontal) => WorkspaceLayout::SplitHorizontal,
            Some(SplitDirection::Grid) => WorkspaceLayout::DualGrid,
            None => {
                if tab.panes.len() >= 4 {
                    WorkspaceLayout::DualGrid
                } else if tab.panes.len() >= 2 {
                    WorkspaceLayout::SplitVertical
                } else {
                    WorkspaceLayout::Single
                }
            }
        };

        let sessions: Vec<WorkspaceSession> = tab
            .panes
            .iter()
            .enumerate()
            .map(|(idx, pane)| {
                let kind = match pane.kind {
                    SessionKind::Ssh | SessionKind::Mosh | SessionKind::Telnet => {
                        WorkspaceSessionKind::Ssh
                    }
                    SessionKind::Serial | SessionKind::Local => WorkspaceSessionKind::Local,
                    SessionKind::RemoteDesktop => {
                        if let Some(rd) = &tab.remote_desktop_state {
                            match rd.protocol {
                                RemoteDesktopProtocol::Vnc => WorkspaceSessionKind::Vnc,
                                RemoteDesktopProtocol::Rdp => WorkspaceSessionKind::Rdp,
                            }
                        } else {
                            WorkspaceSessionKind::Local
                        }
                    }
                    SessionKind::Sftp => WorkspaceSessionKind::Sftp,
                };
                let host = match &self.hosts {
                    HostState::Loaded(hosts) if pane.kind == SessionKind::Ssh => pane
                        .host_id
                        .and_then(|id| hosts.iter().find(|host| host.id == id && host.is_ssh())),
                    _ => None,
                };
                let destination = host.map(|host| host.destination.clone()).or_else(|| {
                    if let Some(rd) = &tab.remote_desktop_state {
                        let (h, p) = rd
                            .target
                            .split_once(':')
                            .and_then(|(h, p)| p.parse::<u16>().ok().map(|port| (h, port)))
                            .unwrap_or((rd.target.as_str(), 5900));
                        SshDestination::new(h, rd.username.as_deref().unwrap_or(""), p).ok()
                    } else {
                        None
                    }
                });
                WorkspaceSession {
                    name: pane.name.clone(),
                    kind,
                    destination,
                    host_id: host.map(|host| host.id),
                    startup_command: None,
                    working_directory: None,
                    pane_index: idx,
                    excluded_from_broadcast: self.broadcast_manager.is_pane_excluded(pane.id),
                }
            })
            .collect();

        if sessions.iter().any(|session| {
            session.kind != WorkspaceSessionKind::Local && session.destination.is_none()
        }) {
            self.desktop.message = Some(
                "Save this layout in Workspaces and choose the remote hosts explicitly.".into(),
            );
            cx.notify();
            return;
        }
        let ws_name = format!("{} Workspace", tab.name);
        let layout_str = layout.as_str().to_string();
        let tags = vec!["workspace".to_string(), layout_str.clone()];
        let active_vault_id = self.active_vault_id.clone();

        let task = cx.background_executor().spawn(async move {
            let runtime = tokio::runtime::Builder::new_current_thread()
                .build()
                .map_err(|e| e.to_string())?;
            runtime.block_on(async {
                let mut store = HostStore::open_with_key(&path, vault_key.as_ref())
                    .await
                    .map_err(|e| e.to_string())?;
                if let Ok(vid) = shellumi_core::VaultId::new(&active_vault_id) {
                    store.set_vault_id(vid);
                }
                store
                    .add_workspace(
                        &ws_name,
                        Some("Saved from active tab layout"),
                        &layout_str,
                        &sessions,
                        &tags,
                    )
                    .await
                    .map_err(|e| e.to_string())
            })
        });

        cx.spawn(async move |app, cx| {
            let result = task.await;
            let _ = app.update(cx, |app, cx| {
                if result.is_ok() {
                    app.load_workspaces(cx);
                }
                cx.notify();
            });
        })
        .detach();
    }

    pub(crate) fn load_workspace(
        &mut self,
        workspace_id: i64,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        let Some(ws) = self
            .workspaces
            .iter()
            .find(|w| w.id == workspace_id)
            .cloned()
        else {
            return;
        };
        let Some(database) = self.active_vault_db_path() else {
            return;
        };
        if ws.sessions.is_empty() {
            self.desktop.message = Some("This workspace has no saved sessions. Edit it and add terminal panes.".into());
            cx.notify();
            return;
        }
        let scope = self.current_vault_scope();
        let active_vault_id = self.active_vault_id.clone();
        let active_key = self.active_vault_key();
        let prepared = ws.clone();
        let local_shell = TerminalCommand::configured_local_shell(
            &self.desktop.preferences.local_shell,
        );
        let handle = window.window_handle();
        self.desktop.message = Some("Resolving workspace identities…".into());
        let task = cx.background_executor().spawn(async move {
            let runtime = tokio::runtime::Builder::new_current_thread()
                .build()
                .map_err(|e| e.to_string())?;
            runtime.block_on(async move {
                let mut commands = Vec::new();
                for session in &prepared.sessions {
                    if session.kind == WorkspaceSessionKind::Local {
                        commands.push(local_shell.clone());
                        continue;
                    }
                    if session.kind == WorkspaceSessionKind::Vnc
                        || session.kind == WorkspaceSessionKind::Rdp
                    {
                        commands.push(TerminalCommand::new(""));
                        continue;
                    }
                    let plan = if let Some(id) = session.host_id {
                        shellumi_storage::desktop::resolve_connection_with_key(
                            &database,
                            id,
                            Some(&active_vault_id),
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
                    let (program, args) = if session.kind == WorkspaceSessionKind::Sftp {
                        ("sftp", plan.sftp_arguments.clone())
                    } else {
                        ("ssh", plan.ssh_arguments.clone())
                    };
                    commands.push(askpass::command(program, args, &plan)?);
                }
                Ok::<_, String>(commands)
            })
        });
        cx.spawn(async move |app, cx| {
            let result = task.await;
            let _ = handle.update(cx, |_, window, cx| {
                let _ = app.update(cx, |app, cx| {
                    if app.current_vault_scope() != scope {
                        tracing::warn!("Discarded stale workspace launch");
                        return;
                    }
                    match result {
                    Ok(commands) => {
                        app.desktop.message = None;
                        app.start_workspace(ws, commands, window, cx);
                    }
                    Err(error) => {
                        app.desktop.message = Some(format!("Workspace could not start: {error}"));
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
        commands: Vec<TerminalCommand>,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        if ws.sessions.iter().any(|session| {
            session.kind != WorkspaceSessionKind::Local && session.destination.is_none()
        }) {
            self.desktop.message = Some("This workspace has a remote session without a destination. Edit the workspace and select its hosts again.".into());
            cx.notify();
            return;
        }
        let tab_id = self.next_tab_id.wrapping_add(1);
        self.next_tab_id = tab_id;

        let mut panes = Vec::new();
        let session_specs = if ws.sessions.is_empty() {
            vec![WorkspaceSession {
                name: ws.name.clone(),
                kind: WorkspaceSessionKind::Local,
                destination: None,
                host_id: None,
                startup_command: None,
                working_directory: None,
                pane_index: 0,
                excluded_from_broadcast: false,
            }]
        } else {
            ws.sessions.clone()
        };

        let mut events_to_bind = Vec::new();
        let mut first_rd_state = None;

        self.broadcast_manager = BroadcastManager::new(session_specs.len());

        for (idx, sess) in session_specs.iter().enumerate() {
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
                WorkspaceSessionKind::Sftp => SessionKind::Sftp,
                WorkspaceSessionKind::Vnc | WorkspaceSessionKind::Rdp => SessionKind::RemoteDesktop,
            };

            let session = if sess.kind == WorkspaceSessionKind::Local {
                Some(Session::start(
                    commands.get(idx).cloned().unwrap_or_else(|| {
                        TerminalCommand::configured_local_shell(&self.desktop.preferences.local_shell)
                    }),
                ))
            } else if sess.kind == WorkspaceSessionKind::Ssh
                || sess.kind == WorkspaceSessionKind::Sftp
            {
                Some(Session::start(commands[idx].clone()))
            } else {
                None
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
                    show_diagnostics: false,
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
        let layout_tree = SplitNode::from_panes(&pane_ids, split);
        let tab = SessionTab {
            id: tab_id,
            name: ws.name,
            kind: panes.first().map(|p| p.kind).unwrap_or(SessionKind::Local),
            panes,
            active_pane_idx: 0,
            split,
            layout_tree,
            sftp_state: None,
            remote_desktop_state: first_rd_state,
            multiplayer: None,
            collab_state: None,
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
