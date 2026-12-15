//! Terminal actions.
use super::*;

fn split_search_matches(searchable: &str, query: &str) -> bool {
    let searchable = searchable.to_lowercase();
    query
        .to_lowercase()
        .split_whitespace()
        .all(|term| searchable.contains(term))
}

#[derive(Clone)]
pub(crate) enum TerminalLaunch {
    Pty(TerminalCommand),
    Serial(SerialConfig),
}

pub(crate) struct SerialPaneConnection {
    config: SerialConfig,
    identity: Option<shellumi_core::SerialDeviceIdentity>,
    reconnecting: bool,
}

impl From<TerminalCommand> for TerminalLaunch {
    fn from(command: TerminalCommand) -> Self {
        Self::Pty(command)
    }
}

impl TerminalLaunch {
    pub(super) fn snippet_context(
        &self,
        kind: SessionKind,
    ) -> crate::ui::terminal_tools::PaneSnippetContext {
        crate::ui::terminal_tools::PaneSnippetContext::for_launch(
            kind,
            match self {
                Self::Pty(command) => Some(command.program.as_str()),
                Self::Serial(_) => None,
            },
        )
    }

    pub(super) fn start(self) -> (Session, Option<SerialPaneConnection>) {
        match self {
            Self::Pty(command) => (Session::start(command), None),
            Self::Serial(config) => (
                Session::start_serial(config.clone()),
                Some(SerialPaneConnection {
                    config,
                    identity: None,
                    reconnecting: false,
                }),
            ),
        }
    }
}

fn parse_serial_quick_connect(target: &str) -> Option<Result<SerialConfig, String>> {
    let (scheme, address) = target.split_once(':')?;
    if !scheme.eq_ignore_ascii_case("serial") {
        return None;
    }
    Some((|| {
        let (device, baud) = match address.rsplit_once('@') {
            Some((device, baud)) => (
                device,
                baud.trim().parse::<u32>().map_err(|_| {
                    "Enter a serial baud rate after @, for example serial:COM3@9600.".to_owned()
                })?,
            ),
            None => (address, SerialConfig::default().baud_rate),
        };
        SerialConfig::new(device, baud).map_err(|error| error.to_string())
    })())
}

impl Shellumi {
    pub(crate) fn quick_connect(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        let target = self.quick_connect_input.read(cx).value().trim().to_string();
        if target.is_empty() {
            return;
        }

        if let Some(serial) = parse_serial_quick_connect(&target) {
            let config = match serial {
                Ok(config) if matches!(self.hosts, HostState::Loaded(_)) => config,
                Ok(_) => {
                    self.quick_connect_error = Some("Unlock the active vault first.".into());
                    cx.notify();
                    return;
                }
                Err(error) => {
                    self.quick_connect_error = Some(error);
                    cx.notify();
                    return;
                }
            };
            self.quick_connect_error = None;
            self.quick_connect_popover_open = false;
            self.start_session_with_startup(
                config.port.clone(),
                SessionKind::Serial,
                TerminalLaunch::Serial(config),
                None,
                window,
                cx,
            );
            return;
        }

        if let Some((proto, host, port, username)) =
            shellumi_core::parse_graphical_quick_connect(&target)
        {
            self.quick_connect_error = None;
            self.quick_connect_popover_open = false;
            self.quick_connect_input.update(cx, |input, cx| {
                input.clear_secret(cx);
            });
            let rd_proto = match proto {
                ConnectionProtocol::Vnc => RemoteDesktopProtocol::Vnc,
                ConnectionProtocol::Rdp => RemoteDesktopProtocol::Rdp,
                _ => return,
            };
            self.launch_quick_connect_remote_desktop(rd_proto, &host, port, username, window, cx);
            return;
        }

        match shellumi_core::parse_quick_connect_target(&target) {
            Ok(destination) => {
                self.quick_connect_error = None;
                self.quick_connect_popover_open = false;
                let mut arguments = destination.openssh_arguments();
                if self.desktop.preferences.allow_legacy_ssh_algorithms {
                    let options = shellumi_core::connection::supported_legacy_ssh_options();
                    shellumi_core::connection::append_legacy_ssh_options(&mut arguments, &options);
                }
                let command = TerminalCommand::new("ssh").args(arguments);
                self.start_session(target, SessionKind::Ssh, command, window, cx);
            }
            Err(error) => {
                self.quick_connect_error = Some(error.to_string());
                cx.notify();
            }
        }
    }

    pub(crate) fn bind_pane_events(
        &self,
        tab_id: u64,
        pane_id: u64,
        events: async_channel::Receiver<SessionEvent>,
        cx: &mut Context<Self>,
    ) {
        let expected_gen = self
            .tabs
            .iter()
            .find(|t| t.id == tab_id)
            .and_then(|t| t.panes.iter().find(|p| p.id == pane_id))
            .map(|p| p.session_generation)
            .unwrap_or(1);
        cx.spawn(async move |app, cx| {
            while let Ok(event) = events.recv().await {
                let closed = matches!(event, SessionEvent::Closed | SessionEvent::Error(_));
                if app
                    .update(cx, |app, cx| {
                        let active_tab_id = app
                            .active_tab_idx
                            .and_then(|ti| app.tabs.get(ti))
                            .map(|t| t.id);
                        if let Some(tab) = app.tabs.iter_mut().find(|t| t.id == tab_id) {
                            let active_pane_id = tab.panes.get(tab.active_pane_idx).map(|p| p.id);
                            if let Some(pane) = tab.panes.iter_mut().find(|p| p.id == pane_id) {
                                if pane.session_generation != expected_gen {
                                    return;
                                }
                                if let Some(serial) = &mut pane.serial_connection {
                                    if let Some(identity) =
                                        pane.session.as_ref().and_then(Session::serial_device_identity)
                                    {
                                        serial.identity = Some(identity);
                                    }
                                }
                                match event {
                                    SessionEvent::Output(bytes) => {
                                        let follow = pane.scroll.max_offset().height
                                            + pane.scroll.offset().y
                                            <= px(24.0);
                                        let output = pane.terminal.process_output(&bytes);
                                        let term_events = pane.terminal.drain_events();
                                        for ev in term_events {
                                            match ev {
                                                shellumi_terminal::TerminalEvent::ProtocolReply(
                                                    reply,
                                                ) => {
                                                    if let Some(sess) = &pane.session {
                                                        let _ = sess.input(reply);
                                                    }
                                                }
                                                shellumi_terminal::TerminalEvent::Bell => {
                                                    let bell_mode =
                                                        app.desktop.preferences.bell_mode.as_str();
                                                    if app.desktop.preferences.animations_enabled
                                                        && (bell_mode == "visual" || bell_mode == "both")
                                                    {
                                                        pane.bell_flash_until = Some(
                                                            std::time::Instant::now()
                                                                + std::time::Duration::from_millis(
                                                                    160,
                                                                ),
                                                        );
                                                        cx.spawn(async move |app, cx| {
                                                            cx.background_executor()
                                                                .timer(std::time::Duration::from_millis(170))
                                                                .await;
                                                            let _ = app.update(cx, |_, cx| cx.notify());
                                                        })
                                                        .detach();
                                                    }
                                                    let is_active_pane = active_tab_id
                                                        == Some(tab_id)
                                                        && active_pane_id == Some(pane_id);
                                                    if !is_active_pane && bell_mode != "off" {
                                                        pane.has_unread_bell = true;
                                                    }
                                                    if bell_mode == "audible" || bell_mode == "both"
                                                    {
                                                        let vol = f32::from(
                                                            app.desktop.preferences.bell_volume,
                                                        ) / 100.0;
                                                        let _ =
                                                            app.bell_audio.trigger(pane_id, vol);
                                                    }
                                                }
                                                shellumi_terminal::TerminalEvent::PromptMark(
                                                    shellumi_terminal::PromptSemanticMark::CommandFinished {
                                                        exit_code,
                                                    },
                                                ) => {
                                                    let is_active_pane = active_tab_id
                                                        == Some(tab_id)
                                                        && active_pane_id == Some(pane_id);
                                                    if !is_active_pane
                                                        && app.desktop.preferences.bell_mode != "off"
                                                    {
                                                        pane.has_unread_bell = true;
                                                    }
                                                    tracing::debug!(
                                                        pane_id,
                                                        ?exit_code,
                                                        "Command finished semantic prompt mark"
                                                    );
                                                }
                                                shellumi_terminal::TerminalEvent::ClipboardWriteRequest(text) => {
                                                    match app.desktop.preferences.osc52_policy.as_str() {
                                                        "allow_write" => {
                                                            cx.write_to_clipboard(gpui::ClipboardItem::new_string(text));
                                                        }
                                                        "prompt" => {
                                                            pane.message = Some("Remote requested OSC 52 clipboard write (blocked by prompt policy).".to_string());
                                                        }
                                                        _ => {}
                                                    }
                                                }
                                                shellumi_terminal::TerminalEvent::TitleChanged(
                                                    Some(title),
                                                ) if !title.is_empty() => {
                                                    pane.name = title;
                                                }
                                                _ => {}
                                            }
                                        }
                                        if follow {
                                            pane.scroll.scroll_to_bottom();
                                        }
                                        if !pane.search_query.is_empty() {
                                            let opts = shellumi_terminal::SearchOptions {
                                                query: pane.search_query.clone(),
                                                case_sensitive: pane.search_case_sensitive,
                                                regex: pane.search_regex,
                                                max_matches: 10_000,
                                            };
                                            if let Ok(matches) =
                                                pane.terminal.search_with_options(&opts)
                                            {
                                                pane.search_matches = matches;
                                            }
                                        }
                                        let unflushed = pane.terminal.recording_unflushed_bytes();
                                        if !output.is_empty() {
                                            app.broadcast_collab_output(tab_id, &output, cx);
                                        }
                                        if unflushed >= 64 * 1024 {
                                            app.flush_pane_recording_chunk(pane_id, cx);
                                        }
                                    }
                                    SessionEvent::Error(error) => {
                                        pane.terminal.shell_integration_mut().clear_live_history();
                                        pane.message = Some(format!("Session error: {error}"));
                                        pane.session = None;
                                        pane.imported_ssh_key = None;
                                        if pane.terminal.is_recording() {
                                            app.finalize_pane_recording(
                                                pane_id,
                                                "Session error",
                                                cx,
                                            );
                                        }
                                    }
                                    SessionEvent::Closed => {
                                        pane.terminal.shell_integration_mut().clear_live_history();
                                        pane.message = Some("Session ended.".into());
                                        pane.session = None;
                                        pane.imported_ssh_key = None;
                                        if pane.terminal.is_recording() {
                                            app.finalize_pane_recording(
                                                pane_id,
                                                "Session closed",
                                                cx,
                                            );
                                        }
                                    }
                                }
                                cx.notify();
                            }
                        }
                    })
                    .is_err()
                    || closed
                {
                    break;
                }
            }
        })
        .detach();
    }

    pub(crate) fn start_session(
        &mut self,
        name: String,
        kind: SessionKind,
        command: TerminalCommand,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        self.start_session_with_startup(name, kind, command, None, window, cx);
    }

    #[allow(clippy::too_many_arguments)]
    pub(crate) fn start_saved_terminal_session_with_startup(
        &mut self,
        host_id: i64,
        name: String,
        kind: SessionKind,
        command: impl Into<TerminalLaunch>,
        startup: Option<String>,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        let previous_count = self.tabs.len();
        self.start_session_with_startup(name, kind, command, startup, window, cx);
        if self.tabs.len() > previous_count {
            if let Some(pane) = self.tabs.last_mut().and_then(|tab| tab.panes.first_mut()) {
                pane.host_id = Some(host_id);
            }
        }
    }

    /// Close unrelated inspectors before a new session takes over the workspace.
    /// A dirty draft must be resolved explicitly; never discard it on connect.
    pub(crate) fn prepare_new_session_view(&mut self, cx: &mut Context<Self>) -> bool {
        if self.saving {
            return false;
        }
        self.inspector_close(cx);
        if self.inspector_coordinator.is_open() {
            return false;
        }
        self.dismiss_terminal_tools();
        self.pending_terminal_split = None;
        self.session_replay_modal = None;
        self.measured_workspace_width = None;
        self.invalidate_layout();
        true
    }

    pub(crate) fn start_session_with_startup(
        &mut self,
        name: String,
        kind: SessionKind,
        command: impl Into<TerminalLaunch>,
        startup_snippet_name: Option<String>,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        if !self.prepare_new_session_view(cx) {
            return;
        }
        self.next_tab_id = self.next_tab_id.wrapping_add(1);
        let tab_id = self.next_tab_id;
        self.next_tab_id = self.next_tab_id.wrapping_add(1);
        let pane_id = self.next_tab_id;

        let command = command.into();
        let snippet_context = command.snippet_context(kind);
        let (session, serial_connection) = command.start();
        let events = session.events.clone();
        let search_input = cx.new(|cx| TextInput::new(cx, "", "Search output…"));
        let initial_message = startup_snippet_name.as_ref().map(|name| {
            format!(
                "Startup snippet '{}' was not run automatically; run it manually after authentication.",
                name
            )
        });
        let pane = TerminalPane {
            id: pane_id,
            name: name.clone(),
            kind,
            scroll: gpui::ScrollHandle::new(),
            terminal: {
                let mut terminal = Terminal::new(24, 80);
                terminal.set_scrollback_limit(self.desktop.preferences.scrollback_lines);
                terminal
            },
            session: Some(session),
            serial_connection,
            imported_ssh_key: None,
            security_key_enrollment: false,
            message: initial_message,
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
            host_id: None,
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

        let sftp_state = if kind == SessionKind::Sftp {
            let local_path = std::env::current_dir()
                .unwrap_or_else(|_| std::path::PathBuf::from("/"))
                .to_string_lossy()
                .to_string();
            let local_entries = list_local_directory(&local_path, false).unwrap_or_default();
            let remote_path = "/home".to_string();
            let remote_entries = Vec::new();
            Some(SftpBrowserState {
                listing_generation: 0,
                connection_options: SftpConnectOptions::default(),
                host_name: name.clone(),
                destination: None,
                jump_host: None,
                loading: false,
                local_path,
                remote_path,
                local_entries,
                remote_entries,
                selected_local: None,
                selected_remote: None,
                show_hidden: false,
                mode: SftpTabMode::Terminal,
                error: None,
                status_message: None,
                queue: TransferQueue::new(2),
            })
        } else {
            None
        };

        self.tabs.push(SessionTab {
            origin: crate::SessionTabOrigin::capture(self.page, self.active_tab_idx),
            id: tab_id,
            name,
            kind,
            panes: vec![pane],
            active_pane_idx: 0,
            split: None,
            layout_tree: Some(SplitNode::Leaf(pane_id)),
            sftp_state,
            remote_desktop_state: None,
            multiplayer: None,
            collab_state: None,
            winrm: None,
        });
        self.page = None;
        self.active_tab_idx = Some(self.tabs.len() - 1);
        window.focus(&self.focus);
        cx.notify();

        self.bind_pane_events(tab_id, pane_id, events, cx);
    }

    pub(crate) fn split_pane(
        &mut self,
        direction: SplitDirection,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        let Some(tab) = self.active_tab_idx.and_then(|index| self.tabs.get(index)) else {
            return;
        };
        if tab.panes.len() >= 8
            || tab.panes.iter().any(|pane| pane.security_key_enrollment)
            || matches!(tab.kind, SessionKind::RemoteDesktop | SessionKind::Sftp)
            || self.unlock_vault_modal.is_some()
            || !matches!(&self.hosts, HostState::Loaded(_))
        {
            return;
        }
        let Some(pane) = tab.panes.get(tab.active_pane_idx) else {
            return;
        };
        self.pending_terminal_split = Some(TerminalSplitRequest {
            tab_id: tab.id,
            pane_id: pane.id,
            direction,
            vault_id: self.active_vault_id.clone(),
            vault_generation: self.vault_load_generation,
        });
        self.terminal_split_search
            .update(cx, |input, cx| input.set_value("", cx));
        window.focus(&self.terminal_split_search.read(cx).focus_handle(cx));
        cx.notify();
    }

    pub(crate) fn terminal_split_is_current(&self, request: &TerminalSplitRequest) -> bool {
        self.page.is_none()
            && self.unlock_vault_modal.is_none()
            && matches!(&self.hosts, HostState::Loaded(_))
            && request.vault_id == self.active_vault_id
            && request.vault_generation == self.vault_load_generation
            && self
                .active_tab_idx
                .and_then(|index| self.tabs.get(index))
                .is_some_and(|tab| {
                    tab.id == request.tab_id
                        && tab.panes.len() < 8
                        && !matches!(tab.kind, SessionKind::RemoteDesktop | SessionKind::Sftp)
                        && tab.panes.iter().any(|pane| pane.id == request.pane_id)
                })
    }

    fn choose_terminal_split_host(
        &mut self,
        host_id: Option<i64>,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        let Some(request) = self.pending_terminal_split.take() else {
            return;
        };
        if !self.terminal_split_is_current(&request) {
            cx.notify();
            return;
        }
        if let Some(host_id) = host_id {
            let host = match &self.hosts {
                HostState::Loaded(hosts) => hosts.iter().find(|host| host.id == host_id).cloned(),
                _ => None,
            };
            if let Some(host) = host {
                if !matches!(
                    host.protocol(),
                    ConnectionProtocol::Rdp | ConnectionProtocol::Vnc
                ) {
                    self.connect_with_split(&host, Some(request), window, cx);
                }
            }
        } else {
            self.complete_terminal_split(
                request,
                None,
                "Local terminal".into(),
                SessionKind::Local,
                TerminalCommand::configured_local_shell(&self.desktop.preferences.local_shell),
                None,
                window,
                cx,
            );
        }
        cx.notify();
    }

    #[allow(clippy::too_many_arguments)]
    pub(crate) fn complete_terminal_split(
        &mut self,
        request: TerminalSplitRequest,
        host_id: Option<i64>,
        name: String,
        kind: SessionKind,
        command: impl Into<TerminalLaunch>,
        startup_snippet_name: Option<String>,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        if !self.terminal_split_is_current(&request)
            || matches!(kind, SessionKind::RemoteDesktop | SessionKind::Sftp)
        {
            return;
        }
        let tab_id = request.tab_id;
        let direction = request.direction;
        let Some(tab) = self.tabs.iter_mut().find(|tab| tab.id == tab_id) else {
            return;
        };
        self.next_tab_id = self.next_tab_id.wrapping_add(1);
        let pane_id = self.next_tab_id;
        // Update a candidate tree first; an invalid target must not start a PTY.
        let ids: Vec<u64> = tab.panes.iter().map(|pane| pane.id).collect();
        let mut tree = tab
            .layout_tree
            .clone()
            .or_else(|| SplitNode::from_panes(&ids, tab.split));
        let Some(ref mut tree) = tree else {
            return;
        };
        if !tree.split_leaf(request.pane_id, pane_id, direction) {
            return;
        }

        let command = command.into();
        let snippet_context = command.snippet_context(kind);
        let (session, serial_connection) = command.start();
        let events = session.events.clone();
        let search_input = cx.new(|cx| TextInput::new(cx, "", "Search output…"));
        let pane = TerminalPane {
            id: pane_id,
            name,
            kind,
            scroll: gpui::ScrollHandle::new(),
            terminal: {
                let mut terminal = Terminal::new(24, 80);
                terminal.set_scrollback_limit(self.desktop.preferences.scrollback_lines);
                terminal
            },
            session: Some(session),
            serial_connection,
            imported_ssh_key: None,
            security_key_enrollment: false,
            message: startup_snippet_name.map(|name| format!("Startup snippet '{name}' was not run automatically; run it manually after authentication.")),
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
            host_id,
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

        tab.panes.push(pane);
        tab.split = Some(direction);
        tab.layout_tree = Some(tree.clone());
        tab.active_pane_idx = tab.panes.len() - 1;
        window.focus(&self.focus);
        cx.notify();
        self.bind_pane_events(tab_id, pane_id, events, cx);
    }

    pub(crate) fn reconnect_serial_pane(
        &mut self,
        tab_id: u64,
        pane_id: u64,
        cx: &mut Context<Self>,
    ) {
        let scope = self.current_vault_scope();
        let epoch = self.vault_load_generation;
        let is_loaded = matches!(&self.hosts, HostState::Loaded(_));
        let active_vault = self.active_vault_id.as_str();
        let Some(pane) = self
            .tabs
            .iter_mut()
            .find(|tab| tab.id == tab_id)
            .and_then(|tab| tab.panes.iter_mut().find(|pane| pane.id == pane_id))
        else {
            return;
        };
        let Some(serial) = &mut pane.serial_connection else {
            return;
        };
        if serial.reconnecting {
            return;
        }
        if !is_loaded || pane.vault_id != active_vault {
            pane.message = Some("Unlock this pane’s vault before reconnecting.".into());
            cx.notify();
            return;
        }
        if pane.terminal.is_recording()
            || matches!(
                pane.recording_state,
                shellumi_core::RecordingLifecycleState::Finalizing
            )
        {
            pane.message = Some("Finish recording before reconnecting the serial pane.".into());
            cx.notify();
            return;
        }
        let identity = pane
            .session
            .as_ref()
            .and_then(Session::serial_device_identity)
            .or_else(|| serial.identity.clone());
        let Some(identity) = identity else {
            pane.message = Some(
                "Shellumi can’t verify the original adapter. Select the device and connect again."
                    .into(),
            );
            cx.notify();
            return;
        };
        serial.identity = Some(identity.clone());
        serial.reconnecting = true;
        let config = serial.config.clone();
        let worker = pane.session.take().and_then(Session::stop_serial);
        pane.session_generation = pane.session_generation.wrapping_add(1);
        pane.snippet_context = Default::default();
        let generation = pane.session_generation;
        pane.message = Some("Reconnecting to the same serial adapter…".into());
        cx.notify();
        let stopped = cx
            .background_executor()
            .spawn(async move { worker.is_none_or(|worker| worker.join().is_ok()) });
        cx.spawn(async move |entity, cx| {
            let old_port_released = stopped.await;
            let _ = entity.update(cx, |app, cx| {
                let scope_current = app.current_vault_scope() == scope
                    && app.vault_load_generation == epoch
                    && matches!(&app.hosts, HostState::Loaded(_));
                let Some(pane) = app
                    .tabs
                    .iter_mut()
                    .find(|tab| tab.id == tab_id)
                    .and_then(|tab| tab.panes.iter_mut().find(|pane| pane.id == pane_id))
                else {
                    return;
                };
                let Some(serial) = &mut pane.serial_connection else {
                    return;
                };
                if pane.session_generation != generation || !serial.reconnecting {
                    return;
                }
                serial.reconnecting = false;
                if !old_port_released || !scope_current {
                    tracing::warn!(
                        pane_id,
                        "Canceled serial reconnect after session or vault change"
                    );
                    pane.message = Some(
                        "Serial reconnect canceled. Select the device and connect again.".into(),
                    );
                    cx.notify();
                    return;
                }
                let session = Session::start_serial_reconnect(config, identity);
                let events = session.events.clone();
                pane.session_uuid = uuid::Uuid::new_v4().to_string();
                pane.session = Some(session);
                pane.message = None;
                tracing::debug!(pane_id, "Started reconnect to verified serial adapter");
                app.bind_pane_events(tab_id, pane_id, events, cx);
                cx.notify();
            });
        })
        .detach();
    }

    fn filtered_terminal_split_hosts(&self, cx: &Context<Self>) -> Vec<&SavedHost> {
        let query = self
            .terminal_split_search
            .read(cx)
            .value()
            .trim()
            .to_lowercase();
        let HostState::Loaded(hosts) = &self.hosts else {
            return Vec::new();
        };
        let mut results: Vec<_> = hosts
            .iter()
            .filter(|host| {
                if matches!(
                    host.protocol(),
                    ConnectionProtocol::Rdp | ConnectionProtocol::Vnc
                ) {
                    return false;
                }
                let searchable = format!(
                    "{} {} {} {} {} {} {}",
                    host.name,
                    host.destination.host(),
                    host.destination.username(),
                    host.destination.port(),
                    host.group_name.as_deref().unwrap_or_default(),
                    host.tags.join(" "),
                    host.protocol().display_name(),
                );
                split_search_matches(&searchable, &query)
            })
            .collect();
        results.sort_by_key(|host| host.name.to_lowercase());
        results
    }

    pub(crate) fn render_terminal_split_picker(
        &self,
        cx: &mut Context<Self>,
    ) -> Option<gpui::Stateful<gpui::Div>> {
        let request = self.pending_terminal_split.as_ref()?;
        if !self.terminal_split_is_current(request) {
            return None;
        }
        let results = self.filtered_terminal_split_hosts(cx);
        let count = results.len();
        let mut choices = div()
            .id("terminal-split-host-list")
            .w_full()
            .h(px(360.0))
            .min_h_0()
            .max_h(px(360.0))
            .overflow_y_scroll()
            .flex()
            .flex_col()
            .gap_1();
        for host in results {
            let id = host.id;
            let details = format!(
                "{} · {}",
                format_endpoint(
                    host.destination.username(),
                    host.destination.host(),
                    host.destination.port().get(),
                ),
                host.group_name.as_deref().unwrap_or("Ungrouped"),
            );
            choices = choices.child(
                div()
                    .id(("split-host", id as u64))
                    .w_full()
                    .min_w_0()
                    .min_h(px(48.0))
                    .flex_shrink_0()
                    .flex()
                    .items_center()
                    .gap_3()
                    .p_2()
                    .rounded_md()
                    .border_1()
                    .border_color(rgb(MacTheme::BORDER))
                    .bg(rgb(MacTheme::SURFACE))
                    .hover(|style| style.bg(rgb(MacTheme::SURFACE_HOVER)))
                    .cursor_pointer()
                    .child(crate::ui::icon::render_icon(
                        self.saved_host_logo(host).unwrap_or("server"),
                        false,
                        26.0,
                    ))
                    .child(
                        div()
                            .flex_1()
                            .min_w_0()
                            .flex()
                            .flex_col()
                            .child(
                                div()
                                    .text_sm()
                                    .font_weight(FontWeight::MEDIUM)
                                    .child(host.name.clone()),
                            )
                            .child(
                                div()
                                    .text_xs()
                                    .text_color(rgb(MacTheme::TEXT_SECONDARY))
                                    .child(details),
                            ),
                    )
                    .child(
                        div()
                            .flex_shrink_0()
                            .text_xs()
                            .text_color(rgb(MacTheme::TEXT_SECONDARY))
                            .child(host.protocol().display_name()),
                    )
                    .on_click(cx.listener(move |app, _, window, cx| {
                        app.choose_terminal_split_host(Some(id), window, cx);
                    })),
            );
        }
        if count == 0 {
            choices = choices.child(
                div()
                    .p_3()
                    .text_sm()
                    .text_color(rgb(MacTheme::TEXT_SECONDARY))
                    .child("No matching terminal hosts."),
            );
        }
        Some(
            div()
                .id("terminal-split-overlay")
                .occlude()
                .absolute()
                .inset_0()
                .bg(rgba(0x000000a0))
                .flex()
                .items_center()
                .justify_center()
                .p_4()
                .on_key_down(cx.listener(|app, event: &gpui::KeyDownEvent, window, cx| {
                    match event.keystroke.key.as_str() {
                        "escape" => {
                            cx.stop_propagation();
                            app.pending_terminal_split = None;
                            window.focus(&app.focus);
                            cx.notify();
                        }
                        "enter" => {
                            let matches = app.filtered_terminal_split_hosts(cx);
                            let id = if matches.len() == 1 {
                                Some(matches[0].id)
                            } else {
                                None
                            };
                            if let Some(id) = id {
                                cx.stop_propagation();
                                app.choose_terminal_split_host(Some(id), window, cx);
                            }
                        }
                        _ => {}
                    }
                }))
                .child(
                    div()
                        .w(px(600.0))
                        .max_w_full()
                        .min_h_0()
                        .max_h_full()
                        .p_4()
                        .rounded_lg()
                        .bg(rgb(MacTheme::SURFACE))
                        .border_1()
                        .border_color(rgb(MacTheme::BORDER))
                        .flex()
                        .flex_col()
                        .gap_3()
                        .child(
                            div()
                                .text_lg()
                                .font_weight(FontWeight::SEMIBOLD)
                                .child("Split terminal"),
                        )
                        .child(
                            div()
                                .text_sm()
                                .text_color(rgb(MacTheme::TEXT_SECONDARY))
                                .child("Choose a host in this vault or open a local shell."),
                        )
                        .child(self.terminal_split_search.clone())
                        .child(
                            ui::components::AppButton::new(
                                "split-local-terminal",
                                "Local Terminal",
                                ui::components::ButtonVariant::Secondary,
                            )
                            .justify_start()
                            .on_click(cx.listener(
                                |app, _, window, cx| {
                                    app.choose_terminal_split_host(None, window, cx);
                                },
                            )),
                        )
                        .child(
                            div()
                                .text_xs()
                                .text_color(rgb(MacTheme::TEXT_SECONDARY))
                                .child(format!("{count} matching saved hosts")),
                        )
                        .child(choices)
                        .child(
                            div().flex().justify_end().child(
                                ui::components::AppButton::new(
                                    "cancel-terminal-split",
                                    "Cancel",
                                    ui::components::ButtonVariant::Ghost,
                                )
                                .on_click(cx.listener(
                                    |app, _, window, cx| {
                                        app.pending_terminal_split = None;
                                        window.focus(&app.focus);
                                        cx.notify();
                                    },
                                )),
                            ),
                        ),
                ),
        )
    }

    pub(crate) fn close_pane(&mut self, pane_id: u64, window: &mut Window, cx: &mut Context<Self>) {
        self.finalize_pane_recording(pane_id, "Pane closed", cx);
        let Some(active_idx) = self.active_tab_idx else {
            return;
        };
        let Some(tab) = self.tabs.get_mut(active_idx) else {
            return;
        };
        if tab.panes.len() > 1 {
            tab.panes.retain(|p| p.id != pane_id);
            tab.layout_tree = tab
                .layout_tree
                .take()
                .and_then(|tree| tree.remove_leaf(pane_id))
                .or_else(|| {
                    let ids: Vec<u64> = tab.panes.iter().map(|p| p.id).collect();
                    SplitNode::from_panes(&ids, tab.split)
                });
            if tab.panes.len() <= 1 {
                tab.split = None;
            }
            tab.active_pane_idx = tab.active_pane_idx.min(tab.panes.len().saturating_sub(1));
            self.broadcast_manager.include_pane(pane_id);
            window.focus(&self.focus);
            cx.notify();
        } else {
            let tab_id = tab.id;
            self.close_tab(tab_id, window, cx);
        }
    }

    pub(crate) fn toggle_search(&mut self, pane_id: u64, cx: &mut Context<Self>) {
        let Some(active_idx) = self.active_tab_idx else {
            return;
        };
        let Some(tab) = self.tabs.get_mut(active_idx) else {
            return;
        };
        if let Some(pane) = tab.panes.iter_mut().find(|p| p.id == pane_id) {
            pane.search_open = !pane.search_open;
            if !pane.search_open {
                pane.search_query.clear();
                pane.search_matches.clear();
                pane.current_match_idx = None;
            }
            cx.notify();
        }
    }

    pub(crate) fn execute_search(&mut self, pane_id: u64, cx: &mut Context<Self>) {
        let Some(active_idx) = self.active_tab_idx else {
            return;
        };
        let Some(tab) = self.tabs.get_mut(active_idx) else {
            return;
        };
        if let Some(pane) = tab.panes.iter_mut().find(|p| p.id == pane_id) {
            let query = pane.search_input.read(cx).value().trim().to_string();
            pane.search_query = query.clone();
            pane.search_error = None;
            if query.is_empty() {
                pane.search_matches = Vec::new();
            } else {
                let opts = shellumi_terminal::SearchOptions {
                    query,
                    case_sensitive: pane.search_case_sensitive,
                    regex: pane.search_regex,
                    max_matches: 10_000,
                };
                match pane.terminal.search_with_options(&opts) {
                    Ok(matches) => pane.search_matches = matches,
                    Err(err) => {
                        pane.search_matches = Vec::new();
                        pane.search_error = Some(err);
                    }
                }
            }
            pane.current_match_idx = if pane.search_matches.is_empty() {
                None
            } else {
                Some(0)
            };
            cx.notify();
        }
    }

    pub(crate) fn toggle_search_case_sensitive(&mut self, pane_id: u64, cx: &mut Context<Self>) {
        if let Some(tab) = self.active_tab_idx.and_then(|i| self.tabs.get_mut(i)) {
            if let Some(pane) = tab.panes.iter_mut().find(|p| p.id == pane_id) {
                pane.search_case_sensitive = !pane.search_case_sensitive;
            }
        }
        self.execute_search(pane_id, cx);
    }

    pub(crate) fn toggle_search_regex(&mut self, pane_id: u64, cx: &mut Context<Self>) {
        if let Some(tab) = self.active_tab_idx.and_then(|i| self.tabs.get_mut(i)) {
            if let Some(pane) = tab.panes.iter_mut().find(|p| p.id == pane_id) {
                pane.search_regex = !pane.search_regex;
            }
        }
        self.execute_search(pane_id, cx);
    }

    fn scroll_pane_to_search_match(&mut self, pane_id: u64) {
        let line_height = self.desktop.preferences.terminal_line_height();
        if let Some(tab) = self.active_tab_idx.and_then(|i| self.tabs.get_mut(i)) {
            if let Some(pane) = tab.panes.iter_mut().find(|p| p.id == pane_id) {
                if let Some(idx) = pane.current_match_idx {
                    if let Some(m) = pane.search_matches.get(idx) {
                        let abs_row = match m.buffer {
                            SearchBuffer::Scrollback(r) => r,
                            SearchBuffer::Screen(r) => pane.terminal.scrollback_count() + r,
                        };
                        let target_y = -(abs_row as f32 * line_height);
                        pane.scroll.set_offset(gpui::point(px(0.0), px(target_y)));
                    }
                }
            }
        }
    }

    pub(crate) fn search_next(&mut self, pane_id: u64, cx: &mut Context<Self>) {
        let Some(active_idx) = self.active_tab_idx else {
            return;
        };
        let Some(tab) = self.tabs.get_mut(active_idx) else {
            return;
        };
        if let Some(pane) = tab.panes.iter_mut().find(|p| p.id == pane_id) {
            let count = pane.search_matches.len();
            if count > 0 {
                let next_idx = match pane.current_match_idx {
                    Some(i) => (i + 1) % count,
                    None => 0,
                };
                pane.current_match_idx = Some(next_idx);
            }
        }
        self.scroll_pane_to_search_match(pane_id);
        cx.notify();
    }

    pub(crate) fn search_prev(&mut self, pane_id: u64, cx: &mut Context<Self>) {
        let Some(active_idx) = self.active_tab_idx else {
            return;
        };
        let Some(tab) = self.tabs.get_mut(active_idx) else {
            return;
        };
        if let Some(pane) = tab.panes.iter_mut().find(|p| p.id == pane_id) {
            let count = pane.search_matches.len();
            if count > 0 {
                let prev_idx = match pane.current_match_idx {
                    Some(0) | None => count - 1,
                    Some(i) => i - 1,
                };
                pane.current_match_idx = Some(prev_idx);
            }
        }
        self.scroll_pane_to_search_match(pane_id);
        cx.notify();
    }

    pub(crate) fn close_tab(&mut self, id: u64, window: &mut Window, cx: &mut Context<Self>) {
        if !self
            .inspector_coordinator
            .request_navigation(crate::ui::inspector::NavigationRequest::CloseTab(id))
        {
            cx.notify();
            return;
        }
        if let Some(pos) = self.tabs.iter().position(|t| t.id == id) {
            if self.tabs[pos].kind == SessionKind::Sftp
                && self.sftp_jobs.keys().any(|(tab, _)| *tab == id)
            {
                if let Some(browser) = &mut self.tabs[pos].sftp_state {
                    browser.status_message = Some(
                        "Wait for the transfers to finish or cancel them before closing this tab."
                            .into(),
                    );
                }
                cx.notify();
                return;
            }
            if self.tabs[pos].remote_desktop_state.is_some() {
                tracing::debug!(tab_id = id, "Closing remote desktop session tab");
            }
            let recording_panes: Vec<u64> = self.tabs[pos]
                .panes
                .iter()
                .filter(|p| p.terminal.is_recording())
                .map(|p| p.id)
                .collect();
            for pid in recording_panes {
                self.finalize_pane_recording(pid, "Tab closed", cx);
            }
            self.sftp_jobs.retain(|(tab_id, _), job| {
                if *tab_id == id {
                    job.control.cancel();
                    false
                } else {
                    true
                }
            });
            self.remote_desktop_release_all_for_tab(id);
            self.rd_canvas_measurements.remove(&id);
            self.rd_canvas_submitted.remove(&id);
            self.rd_pan_state.remove(&id);
            self.rd_resize_state.remove(&id);
            self.rd_input_controllers.remove(&id);
            self.rd_clipboard_brokers.remove(&id);
            self.rd_auto_file_clipboards.remove(&id);
            if self.rd_auto_file_clipboards.is_empty() {
                self.rd_file_clipboard_watch = None;
            }
            self.rd_focus_handles.remove(&id);
            self.rd_credential_edit_gen.remove(&id);
            self.cancel_shared_rdp(id);
            self.shared_rdp_selections.remove(&id);
            self.connection_ops.cancel_for_tab(id);
            if let Some(rd) = &mut self.tabs[pos].remote_desktop_state {
                if let Some(ui_handle) = &rd.ui_handle {
                    let _ = ui_handle
                        .try_send_command(shellumi_remote_desktop::SessionCommand::Disconnect);
                }
                if let Some(pwd) = rd.password.as_mut() {
                    use zeroize::Zeroize;
                    pwd.zeroize();
                }
                rd.password = None;
                rd.ui_handle = None;
                if let Some(image) = rd.render_image.take() {
                    cx.drop_image(image, Some(window));
                }
                if let Some(input) = &rd.password_input {
                    input.update(cx, |input, cx| input.clear_secret(cx));
                }
            }
            self.remove_session_tab(pos, cx);
            window.focus(&self.focus);
        }
    }

    pub(crate) fn remove_session_tab(&mut self, pos: usize, cx: &mut Context<Self>) {
        let tab = self.tabs.remove(pos);
        if self.terminal_tools_tab == Some(tab.id) {
            self.dismiss_terminal_tools();
        }
        if let Some(winrm) = tab.winrm {
            winrm.close(cx);
        }
        self.invalidate_layout();
        (self.page, self.active_tab_idx) = tab_close_destination(
            self.page,
            self.active_tab_idx,
            pos,
            self.tabs.len(),
            tab.origin,
        );
        cx.notify();
    }

    pub(crate) fn select_tab(
        &mut self,
        idx: Option<usize>,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        if !self
            .inspector_coordinator
            .request_navigation(crate::ui::inspector::NavigationRequest::SwitchTab(idx))
        {
            cx.notify();
            return;
        }
        if let Some(prev_idx) = self.active_tab_idx {
            if prev_idx != idx.unwrap_or(usize::MAX) {
                if let Some(prev_id) = self.tabs.get(prev_idx).map(|t| t.id) {
                    self.remote_desktop_release_all_for_tab(prev_id);
                }
            }
        }
        if self.page == Some("Session Logs") {
            self.session_replay_modal = None;
        }
        self.page = None;
        self.active_tab_idx = idx;
        self.poll_active_rd_file_clipboard(cx);
        self.pending_terminal_split = None;
        self.measured_workspace_width = None;
        self.invalidate_layout();
        window.focus(&self.focus);
        if let Some(winrm) = idx
            .and_then(|index| self.tabs.get(index))
            .and_then(|tab| tab.winrm.as_ref())
        {
            winrm.view.read(cx).focus_prompt(window, cx);
        }
        cx.notify();
    }

    pub(crate) fn connect(
        &mut self,
        host: &SavedHost,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        self.connect_with_split(host, None, window, cx);
    }

    fn connect_with_split(
        &mut self,
        host: &SavedHost,
        split: Option<TerminalSplitRequest>,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        if matches!(&self.hosts, crate::HostState::Loaded(hosts) if hosts.iter().any(|current| current.id == host.id && current.destination == host.destination))
        {
            self.desktop
                .host_open_history
                .record(&self.active_vault_id, host.id);
        }
        let proto = host.protocol();
        match proto {
            ConnectionProtocol::Ssh => {
                self.launch_saved_connection_target(host, false, split, window, cx)
            }
            ConnectionProtocol::Mosh => {
                let Some(path) = self.active_vault_db_path() else {
                    return;
                };
                let tab_id = split.as_ref().map(|request| request.tab_id);
                let op_ctx = self.register_connection_op(host.id, window, tab_id, None, 0);
                let host = host.clone();
                let host_id = host.id;
                let active_vault_id_task = op_ctx.vault_id.clone();
                let active_key = self.active_vault_key();
                let handle = window.window_handle();
                self.desktop.message = Some("Resolving Mosh SSH bootstrap credentials…".into());
                cx.notify();

                let task = cx.background_executor().spawn(async move {
                    let runtime = tokio::runtime::Builder::new_current_thread()
                        .build()
                        .map_err(|e| e.to_string())?;
                    runtime.block_on(shellumi_storage::desktop::resolve_connection_with_key(
                        &path,
                        host_id,
                        Some(&active_vault_id_task),
                        active_key.as_ref(),
                    ))
                });

                cx.spawn(async move |app, cx| {
                    let result = task.await;
                    let _ = handle.update(cx, |_, window, cx| {
                        let _ = app.update(cx, |app, cx| {
                            if let Err(reason) = app.authorize_and_consume_connection_op(
                                &op_ctx,
                                Some(window.window_handle().window_id()),
                            ) {
                                tracing::warn!(
                                    host_id = op_ctx.host_id,
                                    operation_id = op_ctx.operation_id,
                                    reason = %reason,
                                    "Discarded stale Mosh credential resolution"
                                );
                                return;
                            }
                            match result {
                                Err(error) => {
                                    app.desktop.message =
                                        Some(format!("Mosh could not start: {error}"));
                                    cx.notify();
                                }
                                Ok(plan) => {
                                    let mosh_cfg = host
                                        .protocol_config
                                        .as_deref()
                                        .and_then(|c| serde_json::from_str::<MoshConfig>(c).ok())
                                        .unwrap_or_default();
                                    let command =
                                        match prepare_mosh_terminal_command(&plan, &mosh_cfg)
                                            .and_then(|(command, handoff)| {
                                                if let Some(handoff) = handoff {
                                                    app.connection_ops.track_ssh_password_handoff(
                                                        &op_ctx, handoff,
                                                    )?;
                                                }
                                                Ok(command)
                                            }) {
                                            Ok(command) => command,
                                            Err(error) => {
                                                tracing::warn!(
                                                    "Mosh launch stopped before authentication"
                                                );
                                                app.desktop.message = Some(error);
                                                cx.notify();
                                                return;
                                            }
                                        };
                                    app.desktop.message = None;
                                    let startup = host.startup_snippet_id.map(|id| {
                                        app.snippets
                                            .iter()
                                            .find(|s| s.id == id)
                                            .map(|s| s.name.clone())
                                            .unwrap_or_else(|| format!("#{id}"))
                                    });
                                    if let Some(request) = split {
                                        app.complete_terminal_split(
                                            request,
                                            Some(host.id),
                                            host.name.clone(),
                                            SessionKind::Mosh,
                                            command,
                                            startup,
                                            window,
                                            cx,
                                        );
                                    } else {
                                        app.start_saved_terminal_session_with_startup(
                                            host.id,
                                            host.name.clone(),
                                            SessionKind::Mosh,
                                            command,
                                            startup,
                                            window,
                                            cx,
                                        );
                                    }
                                }
                            }
                        });
                    });
                })
                .detach();
            }
            ConnectionProtocol::Telnet => {
                let telnet_cfg = host
                    .protocol_config
                    .as_deref()
                    .and_then(|c| serde_json::from_str::<TelnetConfig>(c).ok())
                    .unwrap_or_else(|| {
                        TelnetConfig::new(host.destination.host(), host.destination.port().get())
                            .unwrap_or_default()
                    });
                let telnet_args = telnet_cfg.build_arguments();
                let command = TerminalCommand::new("telnet").args(telnet_args);
                if let Some(request) = split {
                    self.complete_terminal_split(
                        request,
                        Some(host.id),
                        host.name.clone(),
                        SessionKind::Telnet,
                        command,
                        None,
                        window,
                        cx,
                    );
                } else {
                    self.start_saved_terminal_session_with_startup(
                        host.id,
                        host.name.clone(),
                        SessionKind::Telnet,
                        command,
                        None,
                        window,
                        cx,
                    );
                }
            }
            ConnectionProtocol::Serial => {
                let serial_cfg = match SerialConfig::from_saved_config(
                    host.protocol_config.as_deref(),
                    host.destination.host(),
                ) {
                    Ok(config) => config,
                    Err(error) => {
                        tracing::warn!(host_id = host.id, "Rejected invalid saved serial profile");
                        self.desktop.message = Some(format!(
                            "Serial profile is invalid: {error}. Edit the device and serial settings."
                        ));
                        cx.notify();
                        return;
                    }
                };
                let launch = TerminalLaunch::Serial(serial_cfg);
                if let Some(request) = split {
                    self.complete_terminal_split(
                        request,
                        Some(host.id),
                        host.name.clone(),
                        SessionKind::Serial,
                        launch,
                        None,
                        window,
                        cx,
                    );
                } else {
                    self.start_saved_terminal_session_with_startup(
                        host.id,
                        host.name.clone(),
                        SessionKind::Serial,
                        launch,
                        None,
                        window,
                        cx,
                    );
                }
            }
            ConnectionProtocol::Local => {
                let command =
                    TerminalCommand::configured_local_shell(&self.desktop.preferences.local_shell);
                if let Some(request) = split {
                    self.complete_terminal_split(
                        request,
                        Some(host.id),
                        host.name.clone(),
                        SessionKind::Local,
                        command,
                        None,
                        window,
                        cx,
                    );
                } else {
                    self.start_saved_terminal_session_with_startup(
                        host.id,
                        host.name.clone(),
                        SessionKind::Local,
                        command,
                        None,
                        window,
                        cx,
                    );
                }
            }
            ConnectionProtocol::WinRm => {
                if split.is_none() {
                    self.open_winrm_session(host, window, cx);
                } else {
                    self.desktop.message =
                        Some("WinRM opens a PowerShell tab and does not support splitting.".into());
                    cx.notify();
                }
            }
            ConnectionProtocol::Vnc => {
                if split.is_none() {
                    self.launch_remote_desktop(host, RemoteDesktopProtocol::Vnc, window, cx);
                }
            }
            ConnectionProtocol::Rdp => {
                if split.is_none() {
                    self.launch_remote_desktop(host, RemoteDesktopProtocol::Rdp, window, cx);
                }
            }
        }
    }
}

pub(super) fn prepare_mosh_terminal_command(
    plan: &shellumi_core::connection::ConnectionPlan,
    config: &MoshConfig,
) -> Result<
    (
        TerminalCommand,
        Option<shellumi_core::ssh_password_handoff::SshPasswordHandoffRevoker>,
    ),
    String,
> {
    if !plan.uses_vault_password() {
        return build_mosh_terminal_command(plan, config, crate::askpass::environment)
            .map(|command| (command, None));
    }
    // Use the exact resolved SSH policy; the options in the Mosh profile
    // cannot silently redirect a vault password to a different SSH port.
    let mut args = config.build_arguments(&plan.destination, plan.jump_host.as_deref());
    args.retain(|arg| !arg.starts_with("--ssh="));
    let mut ssh = vec!["ssh".to_owned()];
    ssh.extend(
        plan.ssh_arguments
            .iter()
            .take_while(|value| value.as_str() != "--")
            .cloned(),
    );
    let command = ssh
        .iter()
        .map(|a| format!("'{}'", a.replace('\'', "'\\''")))
        .collect::<Vec<_>>()
        .join(" ");
    args.insert(0, format!("--ssh={command}"));
    Ok(crate::askpass::process_credentials(plan)?.attach(TerminalCommand::new("mosh").args(args)))
}

pub(crate) fn build_mosh_terminal_command(
    plan: &shellumi_core::connection::ConnectionPlan,
    mosh_cfg: &MoshConfig,
    askpass_env_fn: impl FnOnce(
        &shellumi_core::connection::ConnectionPlan,
    ) -> Result<Vec<(String, String)>, String>,
) -> Result<TerminalCommand, String> {
    let mut mosh_args = mosh_cfg.build_arguments(&plan.destination, plan.jump_host.as_deref());
    let mut ssh_parts = vec![
        "ssh".to_string(),
        "-p".to_string(),
        plan.destination.port().get().to_string(),
    ];
    if let Some(ref key_path) = plan.identity_file {
        ssh_parts.push("-i".to_string());
        ssh_parts.push(key_path.clone());
    }
    if let Some(ref cert_path) = plan.certificate_file {
        ssh_parts.push("-o".to_string());
        ssh_parts.push(format!("CertificateFile={cert_path}"));
    }
    for (flag, val) in &plan.authentication_options {
        ssh_parts.push(flag.clone());
        ssh_parts.push(val.clone());
    }
    let escaped_ssh = ssh_parts
        .iter()
        .map(|a| format!("'{}'", a.replace('\'', "'\\''")))
        .collect::<Vec<_>>()
        .join(" ");
    mosh_args.insert(0, format!("--ssh={escaped_ssh}"));

    let env_vars = askpass_env_fn(plan)
        .map_err(|err| format!("Failed to configure SSH askpass for Mosh: {err}"))?;
    let mut command = TerminalCommand::new("mosh").args(mosh_args);
    for (k, v) in env_vars {
        command = command.env(k, v);
    }
    Ok(command)
}

// A background close must not undo navigation the user already performed.
// An active workspace returns to its originating page without closing other tabs.
fn tab_close_destination(
    page: Option<&'static str>,
    active: Option<usize>,
    removed: usize,
    remaining: usize,
    origin: crate::SessionTabOrigin,
) -> (Option<&'static str>, Option<usize>) {
    if page.is_none() && active == Some(removed) {
        match origin {
            crate::SessionTabOrigin::Page(page) => return (Some(page), None),
            crate::SessionTabOrigin::Hosts => return (None, None),
            crate::SessionTabOrigin::Session => {}
        }
    }
    let next = if remaining == 0 {
        None
    } else {
        active.map(|active| {
            if active == removed {
                removed.min(remaining - 1)
            } else if active > removed {
                active - 1
            } else {
                active
            }
        })
    };
    (page, next)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn closing_active_session_returns_to_launch_view_even_with_other_tabs() {
        use crate::SessionTabOrigin as Origin;
        for page in [
            "Workspaces",
            "Overview",
            "Keychain",
            "Port Forwarding",
            "Settings",
            "SFTP Files",
        ] {
            let origin = Origin::capture(Some(page), Some(1));
            for remaining in [0, 1, 3] {
                assert_eq!(
                    tab_close_destination(None, Some(0), 0, remaining, origin),
                    (Some(page), None)
                );
            }
        }
        assert_eq!(
            tab_close_destination(None, Some(1), 1, 1, Origin::capture(None, None)),
            (None, None)
        );
        assert_eq!(
            tab_close_destination(None, Some(0), 0, 1, Origin::capture(None, Some(0))),
            (None, Some(0))
        );
        assert_eq!(
            tab_close_destination(Some("Settings"), None, 0, 1, Origin::Page("Workspaces")),
            (Some("Settings"), None)
        );
        assert_eq!(
            tab_close_destination(None, Some(1), 0, 1, Origin::Page("Workspaces")),
            (None, Some(0))
        );
        assert_eq!(
            tab_close_destination(None, Some(0), 0, 0, Origin::Session),
            (None, None)
        );
    }

    fn sample_mosh_plan() -> shellumi_core::connection::ConnectionPlan {
        let mut plan = shellumi_core::connection::ConnectionPlan::new(
            shellumi_core::SshDestination::new("example.com", "alice", 2222).unwrap(),
            None,
            None,
        )
        .unwrap();
        plan.ssh_arguments.clear();
        plan.sftp_arguments.clear();
        plan.identity_file = Some("/tmp/my 'key'/id_ed25519".into());
        plan.certificate_file = Some("/tmp/my 'cert'/id_ed25519-cert.pub".into());
        plan.authentication_options = vec![("-o".into(), "IdentitiesOnly=yes".into())];
        plan
    }

    #[test]
    fn test_mosh_askpass_failure_aborts_launch_with_actionable_error() {
        let plan = sample_mosh_plan();
        let cfg = MoshConfig::default();
        let err = build_mosh_terminal_command(&plan, &cfg, |_| {
            Err("askpass helper unavailable".to_string())
        })
        .expect_err("askpass error must abort Mosh launch");
        assert!(err.contains("askpass"));
        assert!(err.contains("askpass helper unavailable"));
    }

    #[test]
    fn test_mosh_askpass_success_attaches_env_and_escapes_ssh_bootstrap() {
        let plan = sample_mosh_plan();
        let cfg = MoshConfig::default();
        let cmd = build_mosh_terminal_command(&plan, &cfg, |_| {
            Ok(vec![
                (
                    "SSH_ASKPASS".to_string(),
                    "/tmp/shellumi-askpass".to_string(),
                ),
                ("SSH_ASKPASS_REQUIRE".to_string(), "force".to_string()),
            ])
        })
        .expect("askpass success should build Mosh command");

        assert_eq!(cmd.program, "mosh");
        assert_eq!(
            cmd.env.get("SSH_ASKPASS").map(String::as_str),
            Some("/tmp/shellumi-askpass")
        );
        assert_eq!(
            cmd.env.get("SSH_ASKPASS_REQUIRE").map(String::as_str),
            Some("force")
        );
        let ssh_flag = cmd
            .args
            .iter()
            .find(|a| a.starts_with("--ssh="))
            .expect("should include --ssh bootstrap flag");
        assert!(ssh_flag.contains("'/tmp/my '\\''key'\\''/id_ed25519'"));
        assert!(ssh_flag.contains("'CertificateFile=/tmp/my '\\''cert'\\''/id_ed25519-cert.pub'"));
    }
}

#[cfg(test)]
mod split_search_tests {
    use super::split_search_matches;

    #[test]
    fn filters_large_inventory_by_multiple_case_insensitive_terms() {
        let hosts: Vec<_> = (0..150)
            .map(|i| format!("Host-{i:03} 10.0.0.{i} root production ssh"))
            .collect();
        assert_eq!(
            hosts
                .iter()
                .filter(|host| split_search_matches(host, ""))
                .count(),
            150
        );
        let matches: Vec<_> = hosts
            .iter()
            .filter(|host| split_search_matches(host, "HOST-127 SSH"))
            .collect();
        assert_eq!(matches.len(), 1);
        assert!(matches[0].contains("10.0.0.127"));
        assert!(!hosts.iter().any(|host| split_search_matches(host, "RDP")));
    }
}

#[cfg(test)]
mod serial_launch_tests {
    use super::*;

    #[test]
    fn quick_connect_serial_is_explicit_and_does_not_fall_back_to_ssh() {
        let serial = parse_serial_quick_connect("serial:COM3@9600")
            .unwrap()
            .unwrap();
        assert_eq!(serial.port, "COM3");
        assert_eq!(serial.baud_rate, 9600);
        assert!(parse_serial_quick_connect("serial:COM3@invalid")
            .unwrap()
            .is_err());
        assert!(parse_serial_quick_connect("serial:").unwrap().is_err());
        assert!(parse_serial_quick_connect("ssh:router").is_none());
    }
}
