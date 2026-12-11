//! Remote desktop actions.
use super::*;
use std::time::{Duration, Instant};

const FIRST_FRAME_TIMEOUT: Duration = Duration::from_secs(30);

#[derive(Debug, PartialEq, Eq)]
enum FirstFrameFailure {
    MissingImage,
    NotDrawn,
}

#[derive(Default)]
struct FirstFrameDeadline {
    visible_since: Option<Duration>,
}

impl FirstFrameDeadline {
    fn check(
        &mut self,
        elapsed: Duration,
        has_image: bool,
        visible: bool,
    ) -> Option<FirstFrameFailure> {
        if !has_image {
            self.visible_since = None;
            return (elapsed >= FIRST_FRAME_TIMEOUT).then_some(FirstFrameFailure::MissingImage);
        }
        if !visible {
            self.visible_since = None;
            return None;
        }
        let since = *self.visible_since.get_or_insert(elapsed);
        (elapsed.saturating_sub(since) >= FIRST_FRAME_TIMEOUT)
            .then_some(FirstFrameFailure::NotDrawn)
    }
}

fn saved_credentials_can_connect(
    protocol: RemoteDesktopProtocol,
    source: shellumi_storage::desktop::ResolvedAuthSource,
    username: Option<&str>,
    password: Option<&str>,
) -> bool {
    use shellumi_storage::desktop::ResolvedAuthSource;
    match source {
        ResolvedAuthSource::AskOnConnect => false,
        ResolvedAuthSource::NoAuthentication => protocol == RemoteDesktopProtocol::Vnc,
        _ => {
            password.is_some_and(|value| !value.is_empty())
                && (protocol == RemoteDesktopProtocol::Vnc
                    || username.is_some_and(|value| !matches!(value.trim(), "" | "-")))
        }
    }
}

use shellumi_storage::server_sync::fenced_inventory::{
    prepare_shared_remote_desktop, SharedDesktopSelection, SharedDesktopTarget,
};

struct SharedRdpRequest {
    registry_path: String,
    vault_path: String,
    registry_key: shellumi_core::VaultKey,
    vault_key: shellumi_core::VaultKey,
    vault_id: String,
    selection: SharedDesktopSelection,
    cancel: tokio::sync::watch::Receiver<bool>,
}

fn actual_shared_target(
    config: &shellumi_remote_desktop::SessionConfig,
) -> Result<SharedDesktopTarget, &'static str> {
    if config.protocol != shellumi_remote_desktop::RemoteProtocol::Rdp
        || !config.tls_strict
        || config.password.is_some()
        || config.reconnect_policy.enabled
        || config.enable_audio
        || config.enable_microphone
        || config.shared_folder.is_some()
    {
        return Err("Shared RDP requires an unmodified verified session configuration.");
    }
    let username = config
        .username
        .as_deref()
        .filter(|user| !matches!(*user, "" | "-"))
        .ok_or("Shared RDP requires a verified account.")?;
    let destination = shellumi_core::SshDestination::new(&config.host, username, config.port)
        .map_err(|_| "Shared RDP has an invalid endpoint.")?;
    Ok(SharedDesktopTarget {
        protocol: shellumi_core::ConnectionProtocol::Rdp,
        destination,
        windows_domain: config.domain.clone(),
    })
}

impl SharedRdpRequest {
    async fn authorize(
        &self,
        config: &shellumi_remote_desktop::SessionConfig,
    ) -> Result<shellumi_core::SecretString, &'static str> {
        let actual = actual_shared_target(config)?;
        if *self.cancel.borrow() || &actual != self.selection.target() {
            return Err("The authorized shared host changed. Refresh and select it again.");
        }
        let failure =
            |_| "Could not verify the shared desktop. Unlock and refresh its Server vault.";
        let credentials = shellumi_core::default_credential_store();
        let registry = HostStore::open_with_key(&self.registry_path, Some(&self.registry_key))
            .await
            .map_err(failure)?;
        if registry
            .is_vault_locked(&self.vault_id)
            .await
            .map_err(failure)?
        {
            return Err("The selected shared vault is locked.");
        }
        let binding = registry
            .resolve_verified_remote_vault_binding(&self.vault_id, None)
            .await
            .map_err(failure)?;
        let record = registry
            .get_vault_server_connection(binding.server_connection_id())
            .await
            .map_err(failure)?
            .ok_or("The shared Server connection no longer exists.")?;
        let token = record
            .resolve_auth_token(credentials.as_ref())
            .ok_or("Authenticate the shared Server first.")?;
        let device = record
            .device_id
            .as_deref()
            .and_then(|value| uuid::Uuid::parse_str(value).ok())
            .ok_or("Enroll this device before connecting to the shared vault.")?;
        let mut client = shellumi_core::server::ShellumiServerClient::new(&record.base_url);
        client.set_token(token.expose_secret().to_owned());
        client.set_device_id(device);
        let mut cache = HostStore::open_with_key(&self.vault_path, Some(&self.vault_key))
            .await
            .map_err(failure)?;
        cache.set_vault_id(
            shellumi_core::VaultId::new(&self.vault_id)
                .map_err(|_| "Invalid shared vault identity.")?,
        );
        let grant = prepare_shared_remote_desktop(
            &registry,
            &cache,
            &binding,
            &client,
            credentials.as_ref(),
            &self.selection,
            &actual,
        )
        .await
        .map_err(failure)?;
        if *self.cancel.borrow()
            || registry
                .is_vault_locked(&self.vault_id)
                .await
                .map_err(failure)?
        {
            return Err("Shared RDP authorization was cancelled.");
        }
        grant.into_password_for(&actual).map_err(failure)
    }
}

impl Shellumi {
    pub(crate) fn launch_remote_desktop(
        &mut self,
        host: &SavedHost,
        protocol: RemoteDesktopProtocol,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        self.launch_remote_desktop_with_source(host, protocol, None, window, cx);
    }

    pub(crate) fn launch_shared_rdp(
        &mut self,
        selected: SharedDesktopSelection,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        let still_visible = self
            .shared_desktop_projection
            .as_ref()
            .is_some_and(|(vault, rows)| {
                vault == &self.active_vault_id && rows.contains(&selected)
            });
        if !still_visible
            || self.unlock_vault_modal.is_some()
            || selected.target().protocol != shellumi_core::ConnectionProtocol::Rdp
        {
            return;
        }
        let host = SavedHost {
            id: 0,
            name: selected.name().to_owned(),
            destination: selected.target().destination.clone(),
            group_name: None,
            tags: vec![],
            jump_host: None,
            startup_snippet_id: None,
            protocol: "rdp".into(),
            identity_id: None,
            auth_dependency_unresolved: false,
            unresolved_identity_name: None,
            protocol_config: None,
        };
        self.launch_remote_desktop_with_source(
            &host,
            RemoteDesktopProtocol::Rdp,
            Some(selected),
            window,
            cx,
        );
    }

    fn launch_remote_desktop_with_source(
        &mut self,
        host: &SavedHost,
        protocol: RemoteDesktopProtocol,
        shared: Option<SharedDesktopSelection>,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        if self.inspector_coordinator.is_open() {
            self.inspector_close(cx);
            if self.inspector_coordinator.is_open() {
                // A dirty draft must be resolved before opening the desktop.
                return;
            }
        }
        self.measured_workspace_width = None;
        self.invalidate_layout();
        self.next_tab_id = self.next_tab_id.wrapping_add(1);
        let tab_id = self.next_tab_id;
        self.next_tab_id = self.next_tab_id.wrapping_add(1);
        let pane_id = self.next_tab_id;

        let search_input = cx.new(|cx| TextInput::new(cx, "", "Search output…"));
        let placeholder_pane = TerminalPane {
            id: pane_id,
            name: host.name.clone(),
            kind: SessionKind::RemoteDesktop,
            scroll: gpui::ScrollHandle::new(),
            terminal: Terminal::new(24, 80),
            session: None,
            serial_connection: None,
            imported_ssh_key: None,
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
            host_id: shared.is_none().then_some(host.id),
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

        let (
            target,
            width,
            height,
            color_depth,
            view_only,
            username,
            mut domain,
            mut tls_strict,
            mut enable_audio,
            mut enable_microphone,
        ) = match protocol {
            RemoteDesktopProtocol::Vnc => {
                let vnc_cfg = host.vnc_config().unwrap_or_else(|| {
                    VncConfig::new(host.destination.host(), host.destination.port().get())
                        .unwrap_or_default()
                });
                let user = if matches!(host.destination.username().trim(), "" | "-") {
                    None
                } else {
                    Some(host.destination.username().to_string())
                };
                let target_fmt = if vnc_cfg.host.contains(':') && !vnc_cfg.host.starts_with('[') {
                    format!("[{}]:{}", vnc_cfg.host, vnc_cfg.port)
                } else {
                    format!("{}:{}", vnc_cfg.host, vnc_cfg.port)
                };
                (
                    target_fmt,
                    vnc_cfg.width as u32,
                    vnc_cfg.height as u32,
                    vnc_cfg.color_depth,
                    vnc_cfg.view_only,
                    user,
                    None,
                    true,
                    false,
                    false,
                )
            }
            RemoteDesktopProtocol::Rdp => {
                let rdp_cfg = host.rdp_config().unwrap_or_else(|| {
                    RdpConfig::new(host.destination.host(), host.destination.port().get())
                        .unwrap_or_default()
                });
                let user = rdp_cfg.username.clone().or_else(|| {
                    if matches!(
                        host.destination.username().trim(),
                        "" | "-" | shellumi_core::group::INHERITED_USERNAME
                    ) {
                        None
                    } else {
                        Some(host.destination.username().to_string())
                    }
                });
                let target_fmt = if rdp_cfg.host.contains(':') && !rdp_cfg.host.starts_with('[') {
                    format!("[{}]:{}", rdp_cfg.host, rdp_cfg.port)
                } else {
                    format!("{}:{}", rdp_cfg.host, rdp_cfg.port)
                };
                (
                    target_fmt,
                    rdp_cfg.screen_width as u32,
                    rdp_cfg.screen_height as u32,
                    rdp_cfg.color_depth,
                    rdp_cfg.view_only,
                    user,
                    rdp_cfg.domain.clone(),
                    rdp_cfg.tls_strict,
                    rdp_cfg.enable_audio,
                    rdp_cfg.enable_microphone,
                )
            }
        };

        if let Some(selection) = &shared {
            domain = selection.target().windows_domain.clone();
            tls_strict = true;
            enable_audio = false;
            enable_microphone = false;
        }

        let username_input = cx.new(|cx| {
            TextInput::new(
                cx,
                username.as_deref().unwrap_or(""),
                match protocol {
                    RemoteDesktopProtocol::Vnc => "Username (e.g. macOS user account)",
                    RemoteDesktopProtocol::Rdp => "Username (e.g. Administrator)",
                },
            )
        });
        let domain_input =
            cx.new(|cx| TextInput::new(cx, domain.as_deref().unwrap_or(""), "Domain (optional)"));
        let password_input = cx.new(|cx| TextInput::new(cx, "", "Password…").masked());
        cx.observe(&username_input, move |app, _, _| {
            let entry = app.rd_credential_edit_gen.entry(tab_id).or_insert(0);
            *entry = entry.wrapping_add(1);
        })
        .detach();
        cx.observe(&domain_input, move |app, _, _| {
            let entry = app.rd_credential_edit_gen.entry(tab_id).or_insert(0);
            *entry = entry.wrapping_add(1);
        })
        .detach();
        cx.observe(&password_input, move |app, _, _| {
            let entry = app.rd_credential_edit_gen.entry(tab_id).or_insert(0);
            *entry = entry.wrapping_add(1);
        })
        .detach();
        let rd_state = RemoteDesktopState {
            host_name: host.name.clone(),
            target,
            protocol,
            status: RemoteDesktopStatus::NotConnected,
            status_message: Some(format!(
                "Ready to connect to {} via {}",
                host.name,
                match protocol {
                    RemoteDesktopProtocol::Vnc => "RFB / VNC (port 5900)",
                    RemoteDesktopProtocol::Rdp => "MS-RDPBCGR / RDP (port 3389)",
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
            show_diagnostics: false,
            username_input: shared.is_none().then_some(username_input),
            domain_input: shared.is_none().then_some(domain_input),
            password_input: shared.is_none().then_some(password_input),
            enable_audio,
            audio_muted: false,
            audio_volume: 100,
            audio_active: false,
            audio_format: None,
            audio_sample_rate: 44100,
            audio_channels: 2,
            audio_bytes_received: 0,
            enable_microphone,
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
            dynamic_resize_enabled: false,
            shared_folder: None,
            drive_name: None,
            drive_mounted: false,
            drive_bytes_read: 0,
            drive_bytes_written: 0,
            drive_operations_count: 0,
        };

        self.tabs.push(SessionTab {
            origin: crate::SessionTabOrigin::capture(self.page, self.active_tab_idx),
            id: tab_id,
            name: host.name.clone(),
            kind: SessionKind::RemoteDesktop,
            panes: vec![placeholder_pane],
            active_pane_idx: 0,
            split: None,
            layout_tree: Some(SplitNode::Leaf(pane_id)),
            sftp_state: None,
            remote_desktop_state: Some(rd_state),
            multiplayer: None,
            collab_state: None,
            winrm: None,
        });

        self.page = None;
        self.active_tab_idx = Some(self.tabs.len() - 1);
        self.ensure_rd_focus_handle(tab_id, window, cx);
        self.rd_input_controllers.insert(
            tab_id,
            shellumi_remote_desktop::RemoteInputController::new(
                tab_id,
                false,
                shellumi_remote_desktop::InputCapabilities::default(),
            ),
        );
        window.focus(&self.focus);
        cx.notify();

        if let Some(selection) = shared {
            self.shared_rdp_selections.insert(tab_id, selection);
            self.start_shared_rdp_attempt(self.tabs.len() - 1, cx);
        } else {
            self.resolve_saved_remote_desktop_credentials(tab_id, host.id, window, cx);
        }
    }

    pub(crate) fn cancel_shared_rdp(&mut self, tab_id: u64) {
        if let Some(cancel) = self.shared_rdp_cancel.remove(&tab_id) {
            let _ = cancel.send(true);
        }
    }

    pub(crate) fn cancel_shared_rdp_in_vault(&mut self, vault: &str, cx: &mut Context<Self>) {
        let indices: Vec<_> = self
            .tabs
            .iter()
            .enumerate()
            .filter_map(|(idx, tab)| {
                (self.shared_rdp_selections.contains_key(&tab.id)
                    && tab.panes.iter().any(|pane| pane.vault_id == vault))
                .then_some(idx)
            })
            .collect();
        for idx in indices {
            self.remote_desktop_disconnect(idx, cx);
        }
    }

    fn start_shared_rdp_attempt(&mut self, tab_idx: usize, cx: &mut Context<Self>) {
        let Some(tab) = self.tabs.get(tab_idx) else {
            return;
        };
        let id = tab.id;
        let Some(selection) = self.shared_rdp_selections.get(&id).cloned() else {
            return;
        };
        let ready = tab
            .panes
            .iter()
            .any(|pane| pane.vault_id == self.active_vault_id)
            && self.unlock_vault_modal.is_none()
            && self
                .shared_desktop_projection
                .as_ref()
                .is_some_and(|(vault, rows)| {
                    vault == &self.active_vault_id && rows.contains(&selection)
                });
        let options = (
            self.registry_db_path(),
            self.active_vault_db_path(),
            self.vault_key_for(shellumi_storage::LEGACY_LOCAL_VAULT_ID),
            self.active_vault_key(),
        );
        if let (
            true,
            (Some(registry_path), Some(vault_path), Some(registry_key), Some(vault_key)),
        ) = (ready, options)
        {
            self.cancel_shared_rdp(id);
            let (sender, cancel) = tokio::sync::watch::channel(false);
            self.shared_rdp_cancel.insert(id, sender);
            let request = SharedRdpRequest {
                registry_path,
                vault_path,
                registry_key,
                vault_key,
                vault_id: self.active_vault_id.clone(),
                selection,
                cancel,
            };
            self.start_remote_desktop_worker(tab_idx, None, Some(request), cx);
        } else if let Some(rd) = self.tabs[tab_idx].remote_desktop_state.as_mut() {
            rd.status = RemoteDesktopStatus::Error;
            rd.error = Some(
                "Unlock and refresh the original shared vault, then select this host again.".into(),
            );
            rd.status_message = rd.error.clone();
            cx.notify();
        }
    }

    fn resolve_saved_remote_desktop_credentials(
        &mut self,
        tab_id: u64,
        host_id: i64,
        window: &Window,
        cx: &mut Context<Self>,
    ) {
        if let Some(db_path) = self.active_vault_db_path() {
            let Some(rd) = self
                .tabs
                .iter_mut()
                .find(|tab| tab.id == tab_id)
                .and_then(|tab| tab.remote_desktop_state.as_mut())
            else {
                return;
            };
            let generation = rd.connection_generation;
            let protocol = rd.protocol;
            rd.status = RemoteDesktopStatus::Connecting;
            rd.error = None;
            rd.status_message = Some("Looking up saved credentials…".into());
            cx.notify();
            let edit_gen = self
                .rd_credential_edit_gen
                .get(&tab_id)
                .copied()
                .unwrap_or(0);
            let op_ctx = self.register_connection_op(
                host_id,
                window,
                Some(tab_id),
                Some(generation),
                edit_gen,
            );
            let started_at = std::time::Instant::now();
            tracing::debug!(
                tab_id,
                operation_id = op_ctx.operation_id,
                ?protocol,
                "Resolving remote desktop credentials"
            );
            let vault_id = op_ctx.vault_id.clone();
            let vault_key = self.active_vault_key();
            let task = cx.background_executor().spawn(async move {
                let runtime = tokio::runtime::Builder::new_current_thread()
                    .build()
                    .map_err(|e| e.to_string())?;
                runtime.block_on(
                    shellumi_storage::desktop::resolve_remote_desktop_auth_with_key(
                        &db_path,
                        op_ctx.host_id,
                        Some(&vault_id),
                        vault_key.as_ref(),
                    ),
                )
            });

            cx.spawn(async move |app, cx| {
                let mut res = task.await;
                let _ = app.update(cx, |app, cx| {
                    if let Err(reason) = app.authorize_and_consume_connection_op(&op_ctx, None) {
                        tracing::warn!(
                            tab_id = tab_id,
                            operation_id = op_ctx.operation_id,
                            reason = %reason,
                            "Discarded stale remote desktop credential resolution"
                        );
                        if let Ok((_, Some(ref mut pwd), _)) = res {
                            use zeroize::Zeroize;
                            pwd.zeroize();
                        }
                        if let Some(rd) = app.tabs.iter_mut().find(|tab| tab.id == tab_id)
                            .and_then(|tab| tab.remote_desktop_state.as_mut())
                            .filter(|rd| rd.connection_generation == generation && rd.status == RemoteDesktopStatus::Connecting)
                        {
                            rd.status = RemoteDesktopStatus::NotConnected;
                            rd.status_message = Some("Saved credential lookup canceled.".into());
                            cx.notify();
                        }
                        return;
                    }
                    let Some(idx) = app.tabs.iter().position(|tab| tab.id == tab_id) else {
                        return;
                    };
                    let Some(rd) = app.tabs[idx].remote_desktop_state.as_mut() else {
                        return;
                    };
                    rd.status = RemoteDesktopStatus::NotConnected;
                    rd.status_message = Some("Enter credentials to connect.".into());
                    match res {
                        Ok((username, mut password, source)) => {
                            use shellumi_storage::desktop::ResolvedAuthSource;
                            tracing::debug!(
                                tab_id,
                                operation_id = op_ctx.operation_id,
                                elapsed_ms = started_at.elapsed().as_millis() as u64,
                                source = ?std::mem::discriminant(&source),
                                has_password = password.as_ref().is_some_and(|value| !value.is_empty()),
                                "Resolved remote desktop credentials"
                            );
                            if username.is_some()
                                || matches!(source, ResolvedAuthSource::NoAuthentication)
                                || (rd.protocol == RemoteDesktopProtocol::Vnc
                                    && matches!(source, ResolvedAuthSource::SavedIdentity(_) | ResolvedAuthSource::InheritedGroup(_)))
                            {
                                if let Some(input) = &rd.username_input {
                                    input.update(cx, |input, cx| input.set_value(username.as_deref().unwrap_or_default(), cx));
                                }
                                rd.username = username;
                            }
                            let can_connect = saved_credentials_can_connect(
                                rd.protocol, source, rd.username.as_deref(), password.as_deref(),
                            );
                            if can_connect {
                                app.start_remote_desktop_attempt(idx, password.take(), cx);
                            }
                            if let Some(mut password) = password {
                                zeroize::Zeroize::zeroize(&mut password);
                            }
                        }
                        Err(_) => {
                            tracing::warn!(tab_id, operation_id = op_ctx.operation_id, "Saved remote desktop credentials unavailable");
                            rd.status_message = Some("Saved credentials are unavailable. Enter credentials to connect.".into());
                        }
                    }
                    cx.notify();
                });
            })
            .detach();
        }
    }

    pub(crate) fn launch_quick_connect_remote_desktop(
        &mut self,
        protocol: RemoteDesktopProtocol,
        host: &str,
        port: u16,
        username: Option<String>,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        if self.inspector_coordinator.is_open() {
            self.inspector_close(cx);
            if self.inspector_coordinator.is_open() {
                // A dirty draft must be resolved before opening the desktop.
                return;
            }
        }
        self.measured_workspace_width = None;
        self.invalidate_layout();
        self.next_tab_id = self.next_tab_id.wrapping_add(1);
        let tab_id = self.next_tab_id;
        self.next_tab_id = self.next_tab_id.wrapping_add(1);
        let pane_id = self.next_tab_id;

        let display_name = format!("{}:{}", host, port);
        let search_input = cx.new(|cx| TextInput::new(cx, "", "Search output…"));
        let placeholder_pane = TerminalPane {
            id: pane_id,
            name: display_name.clone(),
            kind: SessionKind::RemoteDesktop,
            scroll: gpui::ScrollHandle::new(),
            terminal: Terminal::new(24, 80),
            session: None,
            serial_connection: None,
            imported_ssh_key: None,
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

        let username_input = cx.new(|cx| {
            TextInput::new(
                cx,
                username.as_deref().unwrap_or(""),
                match protocol {
                    RemoteDesktopProtocol::Vnc => "Username (e.g. macOS user account)",
                    RemoteDesktopProtocol::Rdp => "Username (e.g. Administrator)",
                },
            )
        });
        let domain_input = cx.new(|cx| TextInput::new(cx, "", "Domain (optional)"));
        let password_input = cx.new(|cx| TextInput::new(cx, "", "Password…").masked());
        let rd_state = RemoteDesktopState {
            host_name: display_name.clone(),
            target: format!("{}:{}", host, port),
            protocol,
            status: RemoteDesktopStatus::NotConnected,
            status_message: Some(format!(
                "Quick connect to {display_name} via {}",
                match protocol {
                    RemoteDesktopProtocol::Vnc => "RFB / VNC",
                    RemoteDesktopProtocol::Rdp => "RDP",
                }
            )),
            width: 1920,
            height: 1080,
            view_only: false,
            scale_mode: RemoteDesktopScaleMode::Fit,
            color_depth: 32,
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
            domain: None,
            tls_strict: true,
            show_diagnostics: false,
            username_input: Some(username_input),
            domain_input: Some(domain_input),
            password_input: Some(password_input),
            enable_audio: match protocol {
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
            enable_microphone: false,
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
            dynamic_resize_enabled: false,
            shared_folder: None,
            drive_name: None,
            drive_mounted: false,
            drive_bytes_read: 0,
            drive_bytes_written: 0,
            drive_operations_count: 0,
        };

        self.tabs.push(SessionTab {
            origin: crate::SessionTabOrigin::capture(self.page, self.active_tab_idx),
            id: tab_id,
            name: display_name,
            kind: SessionKind::RemoteDesktop,
            panes: vec![placeholder_pane],
            active_pane_idx: 0,
            split: None,
            layout_tree: Some(SplitNode::Leaf(pane_id)),
            sftp_state: None,
            remote_desktop_state: Some(rd_state),
            multiplayer: None,
            collab_state: None,
            winrm: None,
        });

        self.page = None;
        self.active_tab_idx = Some(self.tabs.len() - 1);
        self.ensure_rd_focus_handle(tab_id, window, cx);
        self.rd_input_controllers.insert(
            tab_id,
            shellumi_remote_desktop::RemoteInputController::new(
                tab_id,
                false,
                shellumi_remote_desktop::InputCapabilities::default(),
            ),
        );
        window.focus(&self.focus);
        cx.notify();
    }

    pub(crate) fn remote_desktop_send_shortcut(
        &mut self,
        tab_idx: usize,
        shortcut: shellumi_remote_desktop::RemoteShortcut,
        cx: &mut Context<Self>,
    ) {
        let Some(tab) = self.tabs.get_mut(tab_idx) else {
            return;
        };
        let tab_id = tab.id;
        let Some(rd) = &mut tab.remote_desktop_state else {
            return;
        };
        if rd.view_only {
            rd.last_action_note = Some("View-only mode: shortcut blocked".into());
            cx.notify();
            return;
        }
        if rd.ui_handle.is_none() {
            rd.last_action_note = Some(format!(
                "Shortcut {} ignored (session not connected)",
                shortcut.label()
            ));
            cx.notify();
            return;
        }
        let proto = rd.protocol;
        let is_connected = rd.status == RemoteDesktopStatus::Connected;

        let inputs = match self.rd_input_controllers.get_mut(&tab_id) {
            Some(ctrl) => match ctrl.on_shortcut(shortcut) {
                Ok(inputs) => inputs,
                Err(reason) => {
                    if let Some(tab) = self.tabs.get_mut(tab_idx) {
                        if let Some(rd) = &mut tab.remote_desktop_state {
                            rd.last_action_note = Some(format!(
                                "Shortcut {} rejected ({reason:?})",
                                shortcut.label()
                            ));
                        }
                    }
                    cx.notify();
                    return;
                }
            },
            None => return,
        };

        self.dispatch_rd_inputs(tab_id, inputs);
        if let Some(tab) = self.tabs.get_mut(tab_idx) {
            if let Some(rd) = &mut tab.remote_desktop_state {
                if !self
                    .rd_input_controllers
                    .get(&tab_id)
                    .is_some_and(|c| c.recovery_frozen)
                {
                    rd.last_action_note = Some(format!("Queued shortcut: {}", shortcut.label()));
                    if is_connected {
                        rd.status_message = Some(format!(
                            "Shortcut {} queued for {}",
                            shortcut.label(),
                            match proto {
                                RemoteDesktopProtocol::Vnc => "RFB",
                                RemoteDesktopProtocol::Rdp => "RDP",
                            }
                        ));
                    }
                }
            }
        }
        cx.notify();
    }

    pub(crate) fn remote_desktop_set_scale_mode(
        &mut self,
        tab_idx: usize,
        mode: RemoteDesktopScaleMode,
        cx: &mut Context<Self>,
    ) {
        if let Some(tab) = self.tabs.get_mut(tab_idx) {
            if let Some(rd) = &mut tab.remote_desktop_state {
                rd.scale_mode = mode;
                cx.notify();
            }
        }
    }

    pub(crate) fn remote_desktop_toggle_view_only(
        &mut self,
        tab_idx: usize,
        cx: &mut Context<Self>,
    ) {
        if let Some(tab) = self.tabs.get_mut(tab_idx) {
            let tab_id = tab.id;
            if let Some(rd) = &mut tab.remote_desktop_state {
                let next_enabled = !rd.view_only;
                self.rd_view_only_transition_seq = self.rd_view_only_transition_seq.wrapping_add(1);
                let transition_id = self.rd_view_only_transition_seq;

                let (identity, envelopes): (shellumi_remote_desktop::SessionIdentity, Vec<_>) =
                    if let Some(ctrl) = self.rd_input_controllers.get_mut(&tab_id) {
                        let id = ctrl.identity();
                        let rels = ctrl.begin_view_only_transition(next_enabled, transition_id);
                        (
                            id,
                            rels.into_iter().map(|r| ctrl.wrap_envelope(r)).collect(),
                        )
                    } else {
                        (
                            shellumi_remote_desktop::SessionIdentity::default(),
                            Vec::new(),
                        )
                    };

                if let Some(ui_handle) = &rd.ui_handle {
                    if !identity.is_transport_bound() {
                        rd.last_action_note =
                            Some("View-only transition ignored: transport not active".into());
                        cx.notify();
                        return;
                    }
                    for env in envelopes {
                        if let Err(err) = ui_handle.try_send_command(
                            shellumi_remote_desktop::SessionCommand::InputEnvelope(env),
                        ) {
                            if let Some(ctrl) = self.rd_input_controllers.get_mut(&tab_id) {
                                match ui_handle.request_recovery(
                                    ctrl.identity(),
                                    "View-only release admission failed",
                                ) {
                                    Ok(ticket) if ctrl.install_recovery(&ticket) => {}
                                    Ok(_) => {
                                        ctrl.block_recovery(
                                            "Recovery ticket could not be installed",
                                        );
                                        tracing::error!(
                                            "View-only recovery ticket could not be installed"
                                        );
                                    }
                                    Err(error) => {
                                        ctrl.block_recovery(&error);
                                        tracing::warn!(%error, "View-only recovery rejected");
                                    }
                                }
                            }
                            rd.last_action_note =
                                Some(format!("View-only release recovery triggered: {err}"));
                            break;
                        }
                    }
                    if let Err(err) = ui_handle.try_send_command(
                        shellumi_remote_desktop::SessionCommand::SetViewOnly {
                            identity,
                            enabled: next_enabled,
                            transition_id,
                        },
                    ) {
                        rd.last_action_note =
                            Some(format!("Failed to update view-only policy: {err}"));
                        cx.notify();
                        return;
                    }
                }

                if next_enabled {
                    rd.view_only = true;
                    rd.last_action_note = Some("Enabling view-only mode…".into());
                } else {
                    rd.last_action_note = Some("Requesting interactive control…".into());
                }
                cx.notify();
            }
        }
    }

    pub(crate) fn remote_desktop_toggle_diagnostics(
        &mut self,
        tab_idx: usize,
        cx: &mut Context<Self>,
    ) {
        if let Some(tab) = self.tabs.get_mut(tab_idx) {
            if let Some(rd) = &mut tab.remote_desktop_state {
                rd.show_diagnostics = !rd.show_diagnostics;
                cx.notify();
            }
        }
    }

    pub(crate) fn remote_desktop_disconnect(&mut self, tab_idx: usize, cx: &mut Context<Self>) {
        if let Some(id) = self.tabs.get(tab_idx).map(|tab| tab.id) {
            self.cancel_shared_rdp(id);
        }
        if let Some(tab) = self.tabs.get_mut(tab_idx) {
            let tab_id = tab.id;
            if let Some(rd) = &mut tab.remote_desktop_state {
                if let Some(ctrl) = self.rd_input_controllers.get_mut(&tab_id) {
                    if let Some(ui_handle) = &rd.ui_handle {
                        let rels = ctrl.release_all();
                        for rel in rels {
                            let env = ctrl.wrap_envelope(rel);
                            let _ = ui_handle.try_send_command(
                                shellumi_remote_desktop::SessionCommand::InputEnvelope(env),
                            );
                        }
                    }
                    ctrl.connected = false;
                }
                if let Some(ui_handle) = &rd.ui_handle {
                    let _ = ui_handle
                        .try_send_command(shellumi_remote_desktop::SessionCommand::Disconnect);
                }
                rd.connection_generation = rd.connection_generation.wrapping_add(1);
                rd.ui_handle = None;
                if let Some(image) = rd.render_image.take() {
                    cx.drop_image(image, None);
                }
                rd.framebuffer = None;
                if let Some(input) = &rd.password_input {
                    input.update(cx, |input, cx| input.clear_secret(cx));
                }
                rd.display_control_ready = false;
                rd.status = RemoteDesktopStatus::Disconnected;
                rd.drive_mounted = false;
                rd.drive_name = None;
                rd.error = None;
                rd.status_message = Some("Session disconnected by user.".into());
                rd.last_action_note = Some("Disconnected".into());
                self.rd_resize_state.remove(&tab_id);
                self.rd_canvas_submitted.remove(&tab_id);
                self.rd_pan_state.remove(&tab_id);
                self.connection_ops.cancel_for_tab(tab_id);
                self.invalidate_layout();
                cx.notify();
            }
        }
    }

    pub(crate) fn remote_desktop_edit_credentials(
        &mut self,
        tab_idx: usize,
        cx: &mut Context<Self>,
    ) {
        if self
            .tabs
            .get(tab_idx)
            .is_some_and(|tab| self.shared_rdp_selections.contains_key(&tab.id))
        {
            return;
        }
        if let Some(tab) = self.tabs.get_mut(tab_idx) {
            if let Some(rd) = &mut tab.remote_desktop_state {
                rd.status = RemoteDesktopStatus::NotConnected;
                rd.error = None;
                rd.status_message = Some(format!(
                    "Configure credentials and connect to {} via {}",
                    rd.host_name,
                    match rd.protocol {
                        RemoteDesktopProtocol::Vnc => "RFB / VNC",
                        RemoteDesktopProtocol::Rdp => "MS-RDPBCGR / RDP",
                    }
                ));
                rd.last_action_note = Some("Editing credentials".into());
                cx.notify();
            }
        }
    }

    pub(crate) fn remote_desktop_reconnect(
        &mut self,
        tab_idx: usize,
        window: &Window,
        cx: &mut Context<Self>,
    ) {
        let Some(tab) = self.tabs.get(tab_idx) else {
            return;
        };
        let Some(rd) = tab.remote_desktop_state.as_ref() else {
            return;
        };
        if matches!(
            rd.status,
            RemoteDesktopStatus::Connecting
                | RemoteDesktopStatus::Connected
                | RemoteDesktopStatus::Reconnecting { .. }
        ) {
            tracing::debug!(tab_idx, "Ignored duplicate remote desktop connect request");
            return;
        }
        if self.shared_rdp_selections.contains_key(&tab.id) {
            self.start_shared_rdp_attempt(tab_idx, cx);
            return;
        }
        let password = rd
            .password_input
            .as_ref()
            .map(|input| input.read(cx).value())
            .filter(|value| !value.is_empty())
            .map(str::to_owned);
        // Re-resolve current vault credentials rather than retaining a plaintext
        // password. NotConnected is the explicit manual/authentication prompt.
        if password.is_none()
            && matches!(
                rd.status,
                RemoteDesktopStatus::Disconnected | RemoteDesktopStatus::Error
            )
        {
            if let Some(pane) = tab.panes.iter().find(|pane| pane.host_id.is_some()) {
                let tab_id = tab.id;
                if pane.vault_id != self.active_vault_id
                    || self.unlock_vault_modal.is_some()
                    || self.active_vault_db_path().is_none()
                {
                    tracing::warn!(
                        tab_id,
                        "Saved remote desktop retry requires its unlocked vault"
                    );
                    if let Some(rd) = self.tabs[tab_idx].remote_desktop_state.as_mut() {
                        rd.status_message = Some(
                            "Unlock and select the original host vault before reconnecting.".into(),
                        );
                        rd.error = rd.status_message.clone();
                        rd.status = RemoteDesktopStatus::Error;
                    }
                    cx.notify();
                    return;
                }
                if let Some(host_id) = pane.host_id {
                    self.resolve_saved_remote_desktop_credentials(tab_id, host_id, window, cx);
                    return;
                }
            }
        }

        let needs_password = rd.protocol == RemoteDesktopProtocol::Rdp
            || tab.panes.iter().any(|pane| pane.host_id.is_some());
        if (needs_password && password.is_none())
            || (rd.protocol == RemoteDesktopProtocol::Rdp
                && rd
                    .username_input
                    .as_ref()
                    .is_none_or(|input| input.read(cx).value().trim().is_empty()))
        {
            if let Some(mut password) = password {
                zeroize::Zeroize::zeroize(&mut password);
            }
            self.remote_desktop_edit_credentials(tab_idx, cx);
            return;
        }
        self.start_remote_desktop_attempt(tab_idx, password, cx);
    }

    fn start_remote_desktop_attempt(
        &mut self,
        tab_idx: usize,
        password: Option<String>,
        cx: &mut Context<Self>,
    ) {
        self.start_remote_desktop_worker(tab_idx, password, None, cx);
    }

    fn start_remote_desktop_worker(
        &mut self,
        tab_idx: usize,
        password: Option<String>,
        shared: Option<SharedRdpRequest>,
        cx: &mut Context<Self>,
    ) {
        if self
            .tabs
            .get(tab_idx)
            .is_some_and(|tab| self.shared_rdp_selections.contains_key(&tab.id))
            != shared.is_some()
        {
            if let Some(mut password) = password {
                zeroize::Zeroize::zeroize(&mut password);
            }
            return;
        }
        if let Some(tab) = self.tabs.get_mut(tab_idx) {
            let tab_id = tab.id;
            if let Some(rd) = &mut tab.remote_desktop_state {
                rd.error = None;
                rd.connection_generation = rd.connection_generation.wrapping_add(1);
                rd.display_control_ready = false;
                // A new transport starts at the configured resolution. Do not
                // interrupt Windows logon with a display reactivation.
                rd.dynamic_resize_enabled = false;
                let session_key = crate::RemoteSessionKey {
                    tab_id,
                    connection_generation: rd.connection_generation,
                };
                self.connection_ops.cancel_for_tab(tab_id);
                self.rd_resize_state
                    .entry(tab_id)
                    .or_default()
                    .reset_for_connection(session_key.connection_generation);
                self.layout_epoch = self.layout_epoch.wrapping_add(1);
                self.rd_canvas_measurements.clear();
                self.rd_canvas_submitted.remove(&tab_id);
                self.rd_pan_state.remove(&tab_id);
                let default_port = match rd.protocol {
                    RemoteDesktopProtocol::Vnc => 5900,
                    RemoteDesktopProtocol::Rdp => 3389,
                };
                let (host, port) = if let Some((h_part, p_part)) = rd.target.rsplit_once(':') {
                    let clean_h = h_part.trim_start_matches('[').trim_end_matches(']');
                    let p: u16 = p_part.parse().unwrap_or(default_port);
                    (clean_h.to_string(), p)
                } else {
                    (rd.target.clone(), default_port)
                };

                if let Some(input) = &rd.username_input {
                    let u = input.read(cx).value().trim().to_string();
                    if !matches!(u.as_str(), "" | "-") {
                        rd.username = Some(u);
                    } else {
                        rd.username = None;
                    }
                }

                if let Some(input) = &rd.domain_input {
                    let d = input.read(cx).value().trim().to_string();
                    if !d.is_empty() {
                        rd.domain = Some(d);
                    } else {
                        rd.domain = None;
                    }
                }

                if let Some(image) = rd.render_image.take() {
                    cx.drop_image(image, None);
                }
                rd.framebuffer = None;
                if let Some(handle) = rd.ui_handle.take() {
                    if let Err(error) =
                        handle.try_send_command(shellumi_remote_desktop::SessionCommand::Disconnect)
                    {
                        tracing::debug!(tab_id, %error, "Previous remote desktop worker did not accept disconnect");
                    }
                }
                if let Some(input) = &rd.password_input {
                    input.update(cx, |input, cx| input.clear_secret(cx));
                }

                let (ui_handle, worker_handle) =
                    shellumi_remote_desktop::create_session_channels(512, 256);
                rd.ui_handle = Some(ui_handle.clone());
                let ctrl = self.rd_input_controllers.entry(tab_id).or_insert_with(|| {
                    shellumi_remote_desktop::RemoteInputController::new(
                        tab_id,
                        rd.view_only,
                        shellumi_remote_desktop::InputCapabilities::default(),
                    )
                });
                ctrl.reset_for_transport(rd.connection_generation, 0);
                ctrl.view_only = rd.view_only;
                ctrl.connected = false;
                rd.status = RemoteDesktopStatus::Connecting;
                rd.drive_mounted = false;
                rd.drive_bytes_read = 0;
                rd.drive_bytes_written = 0;
                rd.drive_operations_count = 0;
                let shared_folder = if rd.protocol == RemoteDesktopProtocol::Rdp
                    && !rd.view_only
                    && shared.is_none()
                {
                    rd.shared_folder.clone()
                } else {
                    None
                };
                rd.drive_name = shared_folder
                    .as_ref()
                    .map(|_| shellumi_rdp::SHELLUMI_DRIVE_NAME.into());
                rd.status_message = Some(format!(
                    "Connecting to {host}:{port} via {}…",
                    match rd.protocol {
                        RemoteDesktopProtocol::Vnc => "RFB 3.8",
                        RemoteDesktopProtocol::Rdp => "MS-RDPBCGR / RDP",
                    }
                ));
                rd.last_action_note = Some("Connection initiated".into());
                cx.notify();

                let scale_mode = match rd.scale_mode {
                    RemoteDesktopScaleMode::Fit => shellumi_remote_desktop::ScaleMode::Fit,
                    RemoteDesktopScaleMode::Original => {
                        shellumi_remote_desktop::ScaleMode::Original
                    }
                    RemoteDesktopScaleMode::Fill => shellumi_remote_desktop::ScaleMode::Fill,
                };

                let proto = match rd.protocol {
                    RemoteDesktopProtocol::Vnc => shellumi_remote_desktop::RemoteProtocol::Vnc,
                    RemoteDesktopProtocol::Rdp => shellumi_remote_desktop::RemoteProtocol::Rdp,
                };

                let mut session_cfg = shellumi_remote_desktop::SessionConfig {
                    host,
                    port,
                    protocol: proto,
                    width: rd.width,
                    height: rd.height,
                    color_depth: rd.color_depth,
                    view_only: rd.view_only,
                    clipboard_policy: if rd.clipboard_enabled {
                        shellumi_remote_desktop::ClipboardPolicy::default()
                    } else {
                        shellumi_remote_desktop::ClipboardPolicy::disabled()
                    },
                    scale_mode,
                    username: rd.username.clone(),
                    password,
                    domain: rd.domain.clone(),
                    tls_strict: rd.tls_strict,
                    enable_audio: rd.enable_audio,
                    enable_microphone: rd.enable_microphone,
                    shared_folder,
                    reconnect_policy: if shared.is_some() {
                        shellumi_remote_desktop::ReconnectPolicy::disabled()
                    } else {
                        shellumi_remote_desktop::ReconnectPolicy::default()
                    },
                };

                let fb = match shellumi_remote_desktop::Framebuffer::new(rd.width, rd.height) {
                    Ok(framebuffer) => framebuffer,
                    Err(error) => {
                        tracing::warn!(tab_id, width = rd.width, height = rd.height, %error, "Invalid remote desktop framebuffer size");
                        rd.ui_handle = None;
                        rd.status = RemoteDesktopStatus::Error;
                        rd.error = Some("The configured desktop resolution is unsupported.".into());
                        rd.status_message = rd.error.clone();
                        cx.notify();
                        return;
                    }
                };

                let protocol = rd.protocol;
                let worker_err = worker_handle.clone();
                if let Err(error) = std::thread::Builder::new()
                    .name("shellumi-remote-desktop".into())
                    .spawn(move || {
                        let Ok(runtime) = tokio::runtime::Builder::new_multi_thread()
                            .enable_all()
                            .build()
                        else {
                            let _ =
                                worker_err
                                    .try_send_event(shellumi_remote_desktop::SessionEvent::Error(
                                    "Failed to initialize Tokio runtime for remote desktop session"
                                        .into(),
                                ));
                            let _ = worker_err.try_send_event(
                                shellumi_remote_desktop::SessionEvent::StateChanged(
                                    shellumi_remote_desktop::SessionState::Error(
                                        "Failed to initialize async network runtime".into(),
                                    ),
                                ),
                            );
                            worker_err.close();
                            return;
                        };

                        runtime.block_on(async move {
                            if let Some(request) = shared {
                                let mut cancelled = request.cancel.clone();
                                let auth = request.authorize(&session_cfg).await;
                                drop(request);
                                if *cancelled.borrow() { return; }
                                match auth {
                                    Ok(password) => {
                                        session_cfg.password = Some(password.expose_secret().to_owned());
                                        drop(password);
                                        tokio::select! {
                                            biased;
                                            _ = cancelled.changed() => {}
                                            _ = shellumi_rdp::run_shared_rdp_session(session_cfg, worker_handle, fb) => {}
                                        }
                                    }
                                    Err(message) => {
                                        tracing::warn!("Shared RDP worker authorization failed");
                                        let _ = worker_handle.send_event(shellumi_remote_desktop::SessionEvent::StateChanged(
                                            shellumi_remote_desktop::SessionState::Error(message.into()),
                                        )).await;
                                    }
                                }
                                return;
                            }
                            match protocol {
                                RemoteDesktopProtocol::Vnc => {
                                    let _ = shellumi_vnc::run_vnc_session(
                                        session_cfg,
                                        worker_handle,
                                        fb,
                                    )
                                    .await;
                                }
                                RemoteDesktopProtocol::Rdp => {
                                    let _ = shellumi_rdp::run_rdp_session(
                                        session_cfg,
                                        worker_handle,
                                        fb,
                                    )
                                    .await;
                                }
                            }
                        });
                        worker_err.close();
                    })
                {
                    tracing::error!(tab_id, %error, "Could not start remote desktop worker");
                    rd.ui_handle = None;
                    rd.status = RemoteDesktopStatus::Error;
                    rd.error = Some("Could not start the remote desktop connection.".into());
                    cx.notify();
                    return;
                }

                let proto_name = match rd.protocol {
                    RemoteDesktopProtocol::Vnc => "VNC",
                    RemoteDesktopProtocol::Rdp => "RDP",
                };

                cx.spawn(async move |this, cx| {
                    while let Ok(event) = ui_handle.recv_event().await {
                        let mut keep_running = true;
                        let mut trigger_auto_resize = false;
                        let mut paste_confirmed = false;
                        let mut try_file_clipboard = false;
                        let mut ack_size: Option<(u32, u32)> = None;
                        let mut frame_deadline_epoch = None;
                        let mut next_resize = None;
                        let res = this.update(cx, |app, cx| {
                            let clipboard_window_active = cx.active_window().is_some_and(|handle| {
                                handle.window_id() == app.clipboard_window_id
                            });
                            let is_active_tab = app
                                .active_tab_idx
                                .and_then(|i| app.tabs.get(i))
                                .is_some_and(|t| t.id == session_key.tab_id);
                            let Some(tab) = app.tabs.iter_mut().find(|t| t.id == session_key.tab_id)
                            else {
                                keep_running = false;
                                return;
                            };
                            let Some(rd) = &mut tab.remote_desktop_state else {
                                keep_running = false;
                                return;
                            };
                            if rd.connection_generation != session_key.connection_generation {
                                keep_running = false;
                                return;
                            }
                            match event {
                                shellumi_remote_desktop::SessionEvent::StateChanged(s) => match s {
                                    shellumi_remote_desktop::SessionState::Connecting => {
                                        rd.status = RemoteDesktopStatus::Connecting;
                                        rd.status_message =
                                            Some(format!("Connecting to {proto_name} server…"));
                                    }
                                    shellumi_remote_desktop::SessionState::Connected => {
                                        rd.status = RemoteDesktopStatus::Connected;
                                        try_file_clipboard = true;
                                        rd.status_message =
                                            Some(format!("Waiting for the first {proto_name} desktop frame…"));
                                        if let Some(ctrl) = app.rd_input_controllers.get_mut(&session_key.tab_id) {
                                            ctrl.connected = false;
                                        }
                                        trigger_auto_resize = true;
                                    }
                                    shellumi_remote_desktop::SessionState::Reconnecting {
                                        attempt,
                                        max_attempts,
                                        delay_ms,
                                    } => {
                                        if let Some(ctrl) = app.rd_input_controllers.get_mut(&session_key.tab_id) {
                                            ctrl.release_all();
                                            ctrl.connected = false;
                                        }
                                        if let Some(image) = rd.render_image.take() {
                                            cx.drop_image(image, None);
                                        }
                                        rd.framebuffer = None;
                                        rd.drive_mounted = false;
                                        rd.drive_name = None;
                                        rd.status = RemoteDesktopStatus::Reconnecting {
                                            attempt,
                                            max_attempts,
                                        };
                                        let delay_s = (delay_ms as f64) / 1000.0;
                                        rd.status_message = Some(format!(
                                            "Connection interrupted. Reconnecting (attempt {attempt}/{max_attempts} in {delay_s:.1}s)…"
                                        ));
                                        rd.last_action_note =
                                            Some(format!("Reconnecting ({attempt}/{max_attempts})"));
                                    }
                                    shellumi_remote_desktop::SessionState::Disconnected => {
                                        rd.drive_mounted = false;
                                        rd.drive_name = None;
                                        if let Some(broker) = app.rd_clipboard_brokers.get_mut(&session_key.tab_id) {
                                            broker.reset();
                                        }
                                        if let Some(ctrl) = app.rd_input_controllers.get_mut(&session_key.tab_id) {
                                            ctrl.release_all();
                                            ctrl.connected = false;
                                        }
                                        if rd.status != RemoteDesktopStatus::Error
                                            && rd.error.is_none()
                                        {
                                            rd.status = RemoteDesktopStatus::Disconnected;
                                            rd.status_message = Some(format!(
                                                "Disconnected from {proto_name} server"
                                            ));
                                        }
                                    }
                                    shellumi_remote_desktop::SessionState::Error(err) => {
                                        if let Some(ctrl) = app.rd_input_controllers.get_mut(&session_key.tab_id) {
                                            ctrl.release_all();
                                            ctrl.connected = false;
                                        }
                                        rd.drive_mounted = false;
                                        rd.drive_name = None;
                                        rd.status = RemoteDesktopStatus::Error;
                                        rd.error = Some(err.clone());
                                        rd.status_message = Some(format!("Error: {err}"));
                                    }
                                    _ => {}
                                },
                                shellumi_remote_desktop::SessionEvent::ViewOnlyChanged {
                                    identity,
                                    enabled,
                                    transition_id,
                                } => {
                                    let accepted = app
                                        .rd_input_controllers
                                        .get_mut(&session_key.tab_id)
                                        .is_some_and(|ctrl| {
                                            identity.matches_transport(&ctrl.identity())
                                                && ctrl.ack_view_only_transition(enabled, transition_id)
                                        });
                                    if accepted {
                                        rd.view_only = enabled;
                                        if enabled {
                                            if let Some(state) = app.rd_auto_file_clipboards.get_mut(&session_key.tab_id) {
                                                state.offer = None;
                                                state.baseline = crate::native_clipboard::pasteboard_change_count();
                                            }
                                            rd.drive_mounted = false;
                                            rd.drive_name = None;
                                            rd.shared_folder = None;
                                        }
                                        rd.last_action_note = Some(if enabled {
                                            "View-only mode active".into()
                                        } else {
                                            "Interactive control enabled".into()
                                        });
                                    }
                                }
                                shellumi_remote_desktop::SessionEvent::TransportEpochChanged {
                                    connection_generation: _,
                                    transport_epoch,
                                } => {
                                    if let Some(ctrl) = app.rd_input_controllers.get_mut(&session_key.tab_id) {
                                        let duplicate = ctrl.identity().transport_epoch == transport_epoch
                                            && ctrl.identity().connection_generation == rd.connection_generation
                                            && ctrl.identity().is_transport_bound();
                                        if !duplicate {
                                            if let Some(image) = rd.render_image.take() {
                                                cx.drop_image(image, None);
                                            }
                                            rd.framebuffer = None;
                                            rd.display_control_ready = false;
                                            rd.dynamic_resize_enabled = false;
                                            if let Some(state) = app.rd_auto_file_clipboards.get_mut(&session_key.tab_id) {
                                                state.ready_epoch = None;
                                                state.offer = None;
                                            }
                                            ctrl.connected = false;
                                            app.rd_canvas_submitted.remove(&session_key.tab_id);
                                            app.rd_pan_state.remove(&session_key.tab_id);
                                            if let Some(resize) = app.rd_resize_state.get_mut(&session_key.tab_id) {
                                                resize.reset_for_connection(rd.connection_generation);
                                            }
                                            frame_deadline_epoch = Some(transport_epoch);
                                            ctrl.reset_for_transport(rd.connection_generation, transport_epoch);
                                            ctrl.view_only = rd.view_only;
                                            if let Some(ui_handle) = &rd.ui_handle {
                                                ctrl.input_epoch = ui_handle.set_active_identity(ctrl.identity());
                                            }
                                        }
                                    }
                                }
                                shellumi_remote_desktop::SessionEvent::InputRecovery {
                                    transport_epoch: _,
                                    released_count,
                                    reason,
                                } => {
                                    if released_count > 0 {
                                        rd.last_action_note = Some(format!(
                                            "Released {released_count} held input(s) ({reason})"
                                        ));
                                    }
                                }
                                shellumi_remote_desktop::SessionEvent::RecoveryCompleted {
                                    identity,
                                    input_epoch,
                                    barrier_id,
                                    released_count,
                                    reason,
                                } => {
                                    if let Some(ctrl) = app.rd_input_controllers.get_mut(&session_key.tab_id) {
                                        if ctrl.ack_recovery(&identity, input_epoch, barrier_id, true, &reason) {
                                            rd.last_action_note = Some(format!(
                                                "Input recovery completed ({released_count} released: {reason})"
                                            ));
                                        }
                                    }
                                }
                                shellumi_remote_desktop::SessionEvent::RecoveryFailed {
                                    identity,
                                    input_epoch,
                                    barrier_id,
                                    reason,
                                } => {
                                    if let Some(ctrl) = app.rd_input_controllers.get_mut(&session_key.tab_id) {
                                        if ctrl.ack_recovery(&identity, input_epoch, barrier_id, false, &reason) {
                                            rd.view_only = true;
                                            rd.last_action_note = Some(format!(
                                                "Input recovery failed; session locked fail-closed: {reason}"
                                            ));
                                        }
                                    }
                                }
                                shellumi_remote_desktop::SessionEvent::InputError {
                                    transport_epoch: _,
                                    seq: _,
                                    reason,
                                } => {
                                    if let Some(ctrl) = app.rd_input_controllers.get_mut(&session_key.tab_id) {
                                        ctrl.counters.transport_failed += 1;
                                        ctrl.counters.last_error_category = Some(reason.clone());
                                    }
                                    rd.last_action_note = Some(format!("Input failed: {reason}"));
                                }
                                shellumi_remote_desktop::SessionEvent::RemoteResize {
                                    width,
                                    height,
                                } => {
                                    rd.width = width;
                                    rd.height = height;
                                    ack_size = Some((width, height));
                                }
                                shellumi_remote_desktop::SessionEvent::FrameReady {
                                    transport_epoch,
                                    sequence,
                                    snapshot,
                                } => {
                                    let controller = app.rd_input_controllers.get(&session_key.tab_id);
                                    if rd.status == RemoteDesktopStatus::Connected
                                        && controller.is_some_and(|ctrl| ctrl.identity().transport_epoch == transport_epoch)
                                    {
                                        if let Some(snap) = snapshot {
                                            if let Some(image) = crate::ui::remote_desktop_canvas::create_render_image_from_snapshot(&snap) {
                                                if rd.render_image.is_none() {
                                                    rd.status_message = Some("Preparing the desktop image…".into());
                                                    tracing::debug!(tab_id = session_key.tab_id, generation = session_key.connection_generation, transport_epoch, sequence, width = snap.width, height = snap.height, "First remote desktop image ready to draw");
                                                }
                                                rd.width = snap.width;
                                                rd.height = snap.height;
                                                if let Some(previous) = rd.render_image.replace(image) {
                                                    cx.drop_image(previous, None);
                                                }
                                                rd.framebuffer = Some(snap);
                                            }
                                        }
                                    }
                                }
                                shellumi_remote_desktop::SessionEvent::Metrics(m) => {
                                    rd.fps = m.fps;
                                    rd.latency_ms = m.latency_ms;
                                    if rd.protocol == RemoteDesktopProtocol::Rdp {
                                        tracing::trace!(
                                            tab_id = session_key.tab_id,
                                            frames_decoded = m.frames_decoded,
                                            displayed_sequence = rd.framebuffer.as_ref().map(|frame| frame.sequence),
                                            "RDP UI frame progress"
                                        );
                                        if let Some(ctrl) = app.rd_input_controllers.get(&session_key.tab_id) {
                                            let c = &ctrl.counters;
                                            let has_geometry = app.rd_canvas_measurements
                                                .get(&session_key.tab_id)
                                                .is_some_and(|m| m.layout_epoch == app.layout_epoch);
                                            tracing::trace!(
                                                tab_id = session_key.tab_id,
                                                generation = ctrl.connection_generation,
                                                transport_epoch = ctrl.transport_epoch,
                                                input_epoch = ctrl.input_epoch,
                                                connected = ctrl.connected,
                                                focused = ctrl.focused,
                                                view_only = ctrl.view_only,
                                                recovery_frozen = ctrl.recovery_frozen,
                                                has_geometry,
                                                ui_received = c.ui_received,
                                                accepted = c.accepted,
                                                enqueued = c.enqueued,
                                                rejected_disconnected = c.rejected_disconnected,
                                                rejected_view_only = c.rejected_view_only,
                                                rejected_no_geometry = c.rejected_no_geometry,
                                                rejected_outside_image = c.rejected_outside_image,
                                                rejected_unsupported = c.rejected_unsupported,
                                                queue_errors = c.queue_full_errors,
                                                "RDP UI input progress"
                                            );
                                        }
                                    }
                                }
                                shellumi_remote_desktop::SessionEvent::ServerClipboard(text) => {
                                    if !rd.clipboard_enabled || rd.view_only {
                                        return;
                                    }
                                    rd.clipboard_text = Some(text.clone());
                                    if clipboard_window_active && is_active_tab {
                                        cx.write_to_clipboard(gpui::ClipboardItem::new_string(text.clone()));
                                        let pb_change = crate::native_clipboard::pasteboard_change_count();
                                        app.rd_clipboard_brokers
                                            .entry(session_key.tab_id)
                                            .or_default()
                                            .record_remote_write(pb_change, &text);
                                        rd.last_action_note = Some(
                                            "Remote clipboard text received and copied to local clipboard"
                                                .into(),
                                        );
                                    } else {
                                        rd.last_action_note = Some(
                                            "Remote clipboard received (held in session; inactive or view-only)"
                                                .into(),
                                        );
                                    }
                                }
                                shellumi_remote_desktop::SessionEvent::FileClipboardReady { transport_epoch } => {
                                    if let Some(state) = app.rd_auto_file_clipboards.get_mut(&session_key.tab_id) {
                                        if app.rd_input_controllers.get(&session_key.tab_id).is_some_and(|controller| controller.identity().transport_epoch == transport_epoch) {
                                            state.ready_epoch = Some(transport_epoch);
                                            try_file_clipboard = true;
                                        }
                                    }
                                }
                                shellumi_remote_desktop::SessionEvent::ClipboardFileOffer {
                                    identity, paste_after_offer, clipboard_sequence, result,
                                } => {
                                    let input = app.rd_input_controllers.get(&session_key.tab_id);
                                    if rd.clipboard_enabled && input.is_some_and(|input| input.identity().matches_transport(&identity)) {
                                        let mut paste_requested = paste_after_offer;
                                        if let Some(sequence) = clipboard_sequence {
                                            let Some(state) = app.rd_auto_file_clipboards.get_mut(&session_key.tab_id) else {
                                                return;
                                            };
                                            let Some(offer) = state.offer.as_mut().filter(|offer| offer.identity == identity && offer.sequence == sequence) else {
                                                return;
                                            };
                                            paste_requested |= offer.paste_requested
                                                && crate::native_clipboard::pasteboard_change_count() == sequence;
                                            offer.paste_requested = false;
                                            if result.is_ok() {
                                                offer.acknowledged = true;
                                            } else {
                                                state.offer = None;
                                            }
                                        }
                                        match result {
                                            Ok(()) => {
                                                rd.last_action_note = Some("Files are ready. Paste in the remote file manager.".into());
                                                if paste_requested && clipboard_window_active && is_active_tab
                                                    && !rd.view_only && input.is_some_and(|input| input.focused)
                                                {
                                                    paste_confirmed = true;
                                                }
                                            }
                                            Err(reason) => rd.last_action_note = Some(reason),
                                        }
                                    }
                                }
                                shellumi_remote_desktop::SessionEvent::TransferStarted {
                                    transfer_id,
                                    direction,
                                    file_count,
                                    total_bytes,
                                } => {
                                    rd.last_action_note = Some(format!(
                                        "{direction:?} started: {file_count} file(s), {total_bytes} bytes"
                                    ));
                                    let jobs = app.rd_transfers.entry(session_key.tab_id).or_default();
                                    jobs.push(crate::RdTransferJob {
                                        transfer_id,
                                        direction,
                                        phase: crate::RdTransferPhase::Transferring,
                                        file_count,
                                        files: Vec::new(),
                                        target_dir: None,
                                        bytes_transferred: 0,
                                        total_bytes,
                                        error: None,
                                    });
                                    if jobs.len() > 10 {
                                        jobs.remove(0);
                                    }
                                }
                                shellumi_remote_desktop::SessionEvent::TransferProgress {
                                    transfer_id,
                                    file_index: _,
                                    file_name,
                                    bytes_transferred,
                                    file_total_bytes,
                                } => {
                                    rd.last_action_note = Some(format!(
                                        "Transferring {file_name}: {bytes_transferred}/{file_total_bytes} bytes"
                                    ));
                                    if let Some(jobs) = app.rd_transfers.get_mut(&session_key.tab_id) {
                                        if let Some(job) = jobs.iter_mut().find(|j| j.transfer_id == transfer_id) {
                                            job.bytes_transferred = bytes_transferred;
                                        }
                                    }
                                }
                                shellumi_remote_desktop::SessionEvent::TransferCompleted {
                                    transfer_id,
                                    direction,
                                    files,
                                    target_dir,
                                } => {
                                    if let Some(jobs) = app.rd_transfers.get_mut(&session_key.tab_id) {
                                        if let Some(job) = jobs.iter_mut().find(|j| j.transfer_id == transfer_id) {
                                            job.phase = crate::RdTransferPhase::Completed;
                                            job.files = files.clone();
                                            job.target_dir = target_dir.clone();
                                            job.bytes_transferred = job.total_bytes;
                                        }
                                    }
                                    if direction == shellumi_remote_desktop::TransferDirection::Download
                                        && clipboard_window_active
                                        && is_active_tab
                                        && rd.clipboard_enabled
                                        && !rd.view_only
                                    {
                                        let mut clip_note = format!(
                                            "{direction:?} completed: {} file(s)",
                                            files.len()
                                        );
                                        if let Some(ref dir) = target_dir {
                                            let full_paths: Vec<std::path::PathBuf> = files
                                                .iter()
                                                .map(|f| std::path::Path::new(dir).join(f))
                                                .collect();
                                            if let Err(err) = crate::native_clipboard::write_clipboard_files(&full_paths) {
                                                clip_note = format!(
                                                    "{direction:?} completed ({} file(s)); native clipboard publish skipped: {err}",
                                                    files.len()
                                                );
                                            }
                                        }
                                        rd.last_action_note = Some(clip_note);
                                    } else {
                                        rd.last_action_note = Some(format!(
                                            "{direction:?} completed: {} file(s)",
                                            files.len()
                                        ));
                                    }
                                }
                                shellumi_remote_desktop::SessionEvent::TransferFailed {
                                    transfer_id,
                                    direction,
                                    reason,
                                } => {
                                    if let Some(jobs) = app.rd_transfers.get_mut(&session_key.tab_id) {
                                        if let Some(job) = jobs.iter_mut().find(|j| j.transfer_id == transfer_id) {
                                            job.phase = crate::RdTransferPhase::Failed;
                                            job.error = Some(reason.clone());
                                        }
                                    }
                                    rd.last_action_note = Some(format!(
                                        "{direction:?} failed: {reason}"
                                    ));
                                }
                                shellumi_remote_desktop::SessionEvent::TransferCancelled {
                                    transfer_id,
                                    direction,
                                } => {
                                    if let Some(jobs) = app.rd_transfers.get_mut(&session_key.tab_id) {
                                        if let Some(job) = jobs.iter_mut().find(|j| j.transfer_id == transfer_id) {
                                            job.phase = crate::RdTransferPhase::Cancelled;
                                        }
                                    }
                                    rd.last_action_note = Some(format!("{direction:?} cancelled"));
                                }
                                shellumi_remote_desktop::SessionEvent::ServerFilesReceived {
                                    files,
                                    target_dir,
                                } => {
                                    rd.last_action_note = Some(format!(
                                        "Received {} file(s) into {}",
                                        files.len(),
                                        target_dir
                                    ));
                                }
                                shellumi_remote_desktop::SessionEvent::Bell => {
                                    rd.last_action_note = Some("Terminal bell alert".into());
                                }
                                shellumi_remote_desktop::SessionEvent::SecurityWarning(warning) => {
                                    rd.status_message =
                                        Some(format!("Security: {}", warning.message()));
                                }
                                shellumi_remote_desktop::SessionEvent::AudioStatus {
                                    active,
                                    muted,
                                    volume,
                                    format,
                                    sample_rate,
                                    channels,
                                    bytes_received,
                                } => {
                                    rd.audio_active = active;
                                    rd.audio_muted = muted;
                                    rd.audio_volume = volume;
                                    rd.audio_format = Some(format);
                                    rd.audio_sample_rate = sample_rate;
                                    rd.audio_channels = channels;
                                    rd.audio_bytes_received = bytes_received;
                                }
                                shellumi_remote_desktop::SessionEvent::MicrophoneStatus {
                                    active,
                                    muted,
                                    volume,
                                    format,
                                    sample_rate,
                                    channels,
                                    bytes_sent,
                                    packets_sent,
                                } => {
                                    rd.mic_active = active;
                                    rd.mic_muted = muted;
                                    rd.mic_volume = volume;
                                    rd.mic_format = Some(format);
                                    rd.mic_sample_rate = sample_rate;
                                    rd.mic_channels = channels;
                                    rd.mic_bytes_sent = bytes_sent;
                                    rd.mic_packets_sent = packets_sent;
                                }
                                shellumi_remote_desktop::SessionEvent::DisplayControlCaps {
                                    max_monitors: _,
                                    max_area,
                                } => {
                                    rd.display_control_ready = true;
                                    rd.max_monitor_area = Some(max_area);
                                    // Capability readiness is not proof that Windows has
                                    // finished logging in. Only explicit user opt-in permits
                                    // automatic remote resolution changes.
                                    trigger_auto_resize = rd.dynamic_resize_enabled;
                                }
                                shellumi_remote_desktop::SessionEvent::DriveStatus {
                                    drive_name,
                                    local_path,
                                    mounted,
                                    bytes_read,
                                    bytes_written,
                                    operations_count,
                                } => {
                                    // An event from the wire is not authorization to change
                                    // the local selection. Ignore stale/revoked drive events.
                                    if rd.drive_name.as_deref() == Some(drive_name.as_str())
                                        && rd.shared_folder.as_deref() == Some(std::path::Path::new(&local_path))
                                        && !rd.view_only
                                    {
                                        rd.drive_mounted = mounted;
                                        rd.drive_bytes_read = bytes_read;
                                        rd.drive_bytes_written = bytes_written;
                                        rd.drive_operations_count = operations_count;
                                    }
                                }
                                shellumi_remote_desktop::SessionEvent::AuthenticationRequired => {
                                    if app.shared_rdp_selections.contains_key(&session_key.tab_id) {
                                        rd.status = RemoteDesktopStatus::Error;
                                        rd.error = Some("The verified shared RDP login was rejected.".into());
                                        rd.status_message = rd.error.clone();
                                        cx.notify();
                                        return;
                                    }
                                    tracing::info!(tab_id = session_key.tab_id, generation = session_key.connection_generation, "Remote desktop authentication requires user input");
                                    if let Some(ctrl) = app.rd_input_controllers.get_mut(&session_key.tab_id) {
                                        ctrl.connected = false;
                                    }
                                    rd.ui_handle = None;
                                    rd.status = RemoteDesktopStatus::NotConnected;
                                    rd.error = None;
                                    rd.status_message = Some("Enter credentials accepted by the remote computer.".into());
                                }
                                shellumi_remote_desktop::SessionEvent::Error(err) => {
                                    rd.status = RemoteDesktopStatus::Error;
                                    rd.error = Some(err.clone());
                                    rd.status_message = Some(format!("Error: {err}"));
                                }
                                shellumi_remote_desktop::SessionEvent::ResizeFailed {
                                    width,
                                    height,
                                    reason,
                                } => {
                                    rd.last_action_note = Some(format!(
                                        "Display resize to {width}×{height} failed: {reason}"
                                    ));
                                    let dyn_en = rd.dynamic_resize_enabled;
                                    let epoch = app.layout_epoch;
                                    if let Some(state) =
                                        app.rd_resize_state.get_mut(&session_key.tab_id)
                                    {
                                        if state.connection_generation
                                            == session_key.connection_generation
                                        {
                                            next_resize = state.handle_resize_failed(
                                                (width, height), reason, epoch, dyn_en,
                                            );
                                        }
                                    }
                                }
                                shellumi_remote_desktop::SessionEvent::DisplayControlUnavailable {
                                    reason,
                                } => {
                                    rd.display_control_ready = false;
                                    rd.last_action_note = Some(reason);
                                    if let Some(state) = app.rd_resize_state.get_mut(&session_key.tab_id) {
                                        if state.connection_generation == session_key.connection_generation {
                                            state.cancel_automatic();
                                            state.in_flight = None;
                                        }
                                    }
                                }
                                _ => {}
                            }
                            if let Some(sz) = ack_size {
                                app.handle_rd_resize_acknowledged(session_key, sz, cx);
                            }
                            if let Some(request) = next_resize {
                                app.dispatch_rd_resize(session_key, request, cx);
                            }
                            if let Some(epoch) = frame_deadline_epoch {
                                app.schedule_remote_desktop_frame_deadline(session_key, epoch, cx);
                            }
                            if paste_confirmed {
                                if let Some(index) = app.active_tab_idx {
                                    app.remote_desktop_send_shortcut(index, shellumi_remote_desktop::RemoteShortcut::CtrlV, cx);
                                }
                            }
                            if trigger_auto_resize {
                                app.schedule_rd_auto_resize(session_key.tab_id, cx);
                            }
                            if try_file_clipboard {
                                app.poll_active_rd_file_clipboard(cx);
                            }
                            cx.notify();
                        });
                        if res.is_err() || !keep_running {
                            return;
                        }
                    }
                    let _ = this.update(cx, |app, cx| {
                        let Some(rd) = app.tabs.iter_mut()
                            .find(|tab| tab.id == session_key.tab_id)
                            .and_then(|tab| tab.remote_desktop_state.as_mut())
                            .filter(|rd| rd.connection_generation == session_key.connection_generation)
                        else {
                            return;
                        };
                        rd.ui_handle = None;
                        rd.drive_mounted = false;
                        rd.drive_name = None;
                        rd.display_control_ready = false;
                        if let Some(image) = rd.render_image.take() {
                            cx.drop_image(image, None);
                        }
                        rd.framebuffer = None;
                        app.rd_canvas_submitted.remove(&session_key.tab_id);
                        app.rd_resize_state.remove(&session_key.tab_id);
                        app.rd_pan_state.remove(&session_key.tab_id);
                        if let Some(ctrl) = app.rd_input_controllers.get_mut(&session_key.tab_id) {
                            ctrl.release_all();
                            ctrl.connected = false;
                        }
                        if matches!(rd.status, RemoteDesktopStatus::Connecting
                            | RemoteDesktopStatus::Connected
                            | RemoteDesktopStatus::Reconnecting { .. })
                        {
                            tracing::warn!(tab_id = session_key.tab_id, generation = session_key.connection_generation, "Remote desktop worker exited without a terminal event");
                            rd.status = RemoteDesktopStatus::Error;
                            rd.error = Some("The remote desktop connection ended unexpectedly.".into());
                            rd.status_message = rd.error.clone();
                        }
                        cx.notify();
                    });
                })
                .detach();
            }
        }
    }

    fn schedule_remote_desktop_frame_deadline(
        &self,
        session: crate::RemoteSessionKey,
        transport_epoch: u64,
        cx: &mut Context<Self>,
    ) {
        cx.spawn(async move |app, cx| {
            let started = Instant::now();
            let mut deadline = FirstFrameDeadline::default();
            loop {
                cx.background_executor().timer(Duration::from_secs(1)).await;
                let result = app.update(cx, |app, cx| {
                    let Some(idx) = app.tabs.iter().position(|tab| tab.id == session.tab_id) else {
                        return false;
                    };
                    let Some(rd) = app.tabs[idx].remote_desktop_state.as_ref() else {
                        return false;
                    };
                    if rd.connection_generation != session.connection_generation
                        || app.rd_canvas_submitted.get(&session.tab_id)
                            == Some(&(session.connection_generation, transport_epoch))
                        || !matches!(
                            rd.status,
                            RemoteDesktopStatus::Connecting | RemoteDesktopStatus::Connected
                        )
                        || !app
                            .rd_input_controllers
                            .get(&session.tab_id)
                            .is_some_and(|ctrl| ctrl.identity().transport_epoch == transport_epoch)
                    {
                        return false;
                    }
                    let has_image = rd.render_image.is_some();
                    let visible = app.page.is_none() && app.active_tab_idx == Some(idx);
                    let Some(failure) = deadline.check(started.elapsed(), has_image, visible)
                    else {
                        return true;
                    };
                    tracing::warn!(
                        tab_id = session.tab_id,
                        generation = session.connection_generation,
                        transport_epoch,
                        ?failure,
                        "Timed out waiting for a remote desktop frame"
                    );
                    app.remote_desktop_disconnect(idx, cx);
                    if let Some(rd) = app.tabs[idx].remote_desktop_state.as_mut() {
                        rd.status = RemoteDesktopStatus::Error;
                        rd.error = Some(
                            match failure {
                                FirstFrameFailure::NotDrawn => {
                                    "Shellumi received the remote desktop image but could not draw it."
                                }
                                FirstFrameFailure::MissingImage => {
                                    "The remote computer did not send a usable desktop frame within 30 seconds."
                                }
                            }
                            .into(),
                        );
                        rd.status_message = rd.error.clone();
                    }
                    cx.notify();
                    false
                });
                if !matches!(result, Ok(true)) {
                    break;
                }
            }
        })
        .detach();
    }

    pub(crate) fn remote_desktop_toggle_clipboard(&mut self, tab_id: u64, cx: &mut Context<Self>) {
        let Some(tab) = self
            .active_tab_idx
            .and_then(|idx| self.tabs.get_mut(idx))
            .filter(|tab| tab.id == tab_id)
        else {
            return;
        };
        let Some(rd) = tab.remote_desktop_state.as_mut() else {
            return;
        };
        if rd.status != RemoteDesktopStatus::Connected || rd.view_only {
            return;
        }
        let Some(ui_handle) = &rd.ui_handle else {
            return;
        };
        let Some(identity) = self
            .rd_input_controllers
            .get(&tab_id)
            .map(|ctrl| ctrl.identity())
            .filter(|identity| identity.is_transport_bound())
        else {
            return;
        };
        let enabled = !rd.clipboard_enabled;
        let policy = if enabled {
            shellumi_remote_desktop::ClipboardPolicy::default()
        } else {
            shellumi_remote_desktop::ClipboardPolicy::disabled()
        };
        match ui_handle.try_send_command(
            shellumi_remote_desktop::SessionCommand::SetClipboardPolicy { identity, policy },
        ) {
            Ok(()) => {
                rd.clipboard_enabled = enabled;
                if !enabled {
                    rd.clipboard_text = None;
                }
                if let Some(state) = self.rd_auto_file_clipboards.get_mut(&tab_id) {
                    state.offer = None;
                    state.baseline = crate::native_clipboard::pasteboard_change_count();
                }
                self.rd_clipboard_brokers.entry(tab_id).or_default().reset();
                tracing::debug!(tab_id, enabled, "Changed remote desktop clipboard policy");
            }
            Err(_) => {
                tracing::warn!(
                    tab_id,
                    "Remote desktop clipboard policy change was not queued"
                );
                rd.last_action_note =
                    Some("Could not change clipboard sharing. Reconnect and try again.".into());
            }
        }
        cx.notify();
    }

    pub(crate) fn remote_desktop_sync_clipboard(&mut self, tab_idx: usize, cx: &mut Context<Self>) {
        if self.active_tab_idx != Some(tab_idx)
            || cx
                .active_window()
                .is_none_or(|handle| handle.window_id() != self.clipboard_window_id)
        {
            tracing::debug!("Blocked clipboard sync outside the active remote desktop");
            return;
        }
        if let Some(tab) = self.tabs.get_mut(tab_idx) {
            if let Some(rd) = &mut tab.remote_desktop_state {
                if !rd.clipboard_enabled {
                    return;
                }
                if rd.view_only {
                    rd.last_action_note = Some("View-only mode: clipboard sync blocked".into());
                    cx.notify();
                    return;
                }
                if rd.status != RemoteDesktopStatus::Connected {
                    rd.last_action_note = Some(
                        "Clipboard synchronization requires an active connected session".into(),
                    );
                    cx.notify();
                    return;
                }

                let tab_id = tab.id;
                let identity = self
                    .rd_input_controllers
                    .get(&tab_id)
                    .map(|c| c.identity())
                    .unwrap_or_default();

                // Never fall back to cached remote text when local clipboard has no text
                let local_text = cx.read_from_clipboard().and_then(|item| item.text());
                match local_text {
                    Some(text) => {
                        let pb_change = crate::native_clipboard::pasteboard_change_count();
                        let should_send = self
                            .rd_clipboard_brokers
                            .entry(tab_id)
                            .or_default()
                            .should_send_local_text(pb_change, &text);
                        if !should_send {
                            if let Some(tab) = self.tabs.get_mut(tab_idx) {
                                if let Some(rd) = &mut tab.remote_desktop_state {
                                    rd.last_action_note = Some(
                                        "Clipboard unchanged since remote write (echo suppressed)"
                                            .into(),
                                    );
                                }
                            }
                            cx.notify();
                            return;
                        }
                        if let Some(tab) = self.tabs.get_mut(tab_idx) {
                            if let Some(rd) = &mut tab.remote_desktop_state {
                                if let Some(ui_handle) = &rd.ui_handle {
                                    match ui_handle.try_send_command(
                                        shellumi_remote_desktop::SessionCommand::SendClipboard {
                                            identity,
                                            text,
                                        },
                                    ) {
                                        Ok(()) => {
                                            rd.last_action_note = Some(
                                                "Local clipboard text queued for remote session"
                                                    .into(),
                                            );
                                        }
                                        Err(e) => {
                                            rd.last_action_note = Some(format!(
                                                "Failed to queue clipboard text: {e}"
                                            ));
                                        }
                                    }
                                }
                            }
                        }
                    }
                    None => {
                        rd.last_action_note =
                            Some("Local clipboard contains no text or files".into());
                    }
                }
                cx.notify();
            }
        }
    }

    /// A file paste waits for the peer's CLIPRDR Format List Response. Sending
    /// the key after merely queuing the offer races Explorer's clipboard update.
    pub(crate) fn remote_desktop_paste_transaction(&mut self, tab_id: u64, cx: &mut Context<Self>) {
        let Some(tab_idx) = self.tabs.iter().position(|t| t.id == tab_id) else {
            return;
        };
        let sequence = crate::native_clipboard::pasteboard_change_count();
        let identity = self
            .rd_input_controllers
            .get(&tab_id)
            .map(|ctrl| ctrl.identity());
        if let Some(offer) = self
            .rd_auto_file_clipboards
            .get_mut(&tab_id)
            .and_then(|state| state.offer.as_mut())
            .filter(|offer| {
                sequence != 0
                    && offer.sequence == sequence
                    && identity.is_some_and(|identity| identity.matches_transport(&offer.identity))
            })
        {
            if offer.acknowledged {
                self.remote_desktop_send_shortcut(
                    tab_idx,
                    shellumi_remote_desktop::RemoteShortcut::CtrlV,
                    cx,
                );
            } else {
                offer.paste_requested = true;
            }
            return;
        }
        if self.try_submit_rd_clipboard_files(tab_idx, cx) {
            return;
        }
        self.remote_desktop_sync_clipboard(tab_idx, cx);
        self.remote_desktop_send_shortcut(
            tab_idx,
            shellumi_remote_desktop::RemoteShortcut::CtrlV,
            cx,
        );
    }

    pub(crate) fn poll_active_rd_file_clipboard(&mut self, cx: &mut Context<Self>) {
        use crate::native_clipboard::{
            automatic_file_sequence_is_new, can_automatically_offer_file,
            local_clipboard_file_offer, pasteboard_change_count, record_automatic_file_sequence,
            ClipboardFiles, CLIPBOARD_BUSY,
        };

        if self.page.is_some()
            || self.unlock_vault_modal.is_some()
            || self.command_palette.is_some()
            || cx
                .active_window()
                .is_none_or(|window| window.window_id() != self.clipboard_window_id)
        {
            return;
        }
        let Some(tab) = self
            .active_tab_idx
            .and_then(|index| self.tabs.get_mut(index))
        else {
            return;
        };
        if tab
            .panes
            .iter()
            .any(|pane| pane.vault_id != self.active_vault_id)
        {
            return;
        }
        let Some(rd) = tab.remote_desktop_state.as_mut().filter(|rd| {
            rd.protocol == RemoteDesktopProtocol::Rdp
                && rd.status == RemoteDesktopStatus::Connected
                && rd.clipboard_enabled
                && !rd.view_only
        }) else {
            return;
        };
        let Some(state) = self.rd_auto_file_clipboards.get_mut(&tab.id) else {
            return;
        };
        let Some(identity) = self
            .rd_input_controllers
            .get(&tab.id)
            .map(|controller| controller.identity())
            .filter(|identity| {
                identity.is_transport_bound() && state.ready_epoch == Some(identity.transport_epoch)
            })
        else {
            return;
        };
        let Some(ui) = rd.ui_handle.as_ref() else {
            return;
        };
        if state.offer.is_some_and(|offer| !offer.acknowledged) {
            if state
                .offer
                .is_some_and(|offer| offer.started.elapsed() < Duration::from_secs(5))
            {
                return;
            }
            state.offer = None;
        }

        let sequence_before = pasteboard_change_count();
        if state.baseline == 0 {
            state.baseline = sequence_before;
            return;
        }
        if !automatic_file_sequence_is_new(sequence_before, state.baseline) {
            return;
        }
        let paths = match local_clipboard_file_offer() {
            Ok(ClipboardFiles::Local(paths)) => paths,
            Err(CLIPBOARD_BUSY) => return, // a later foreground tick can retry
            Ok(ClipboardFiles::Empty | ClipboardFiles::AlreadyRemote) => {
                record_automatic_file_sequence(sequence_before);
                return;
            }
            Err(_) => {
                tracing::debug!(
                    tab_id = tab.id,
                    "Could not read the automatic RDP file clipboard"
                );
                record_automatic_file_sequence(sequence_before);
                return;
            }
        };
        let sequence = pasteboard_change_count();
        if sequence != sequence_before {
            // The native clipboard can replace or render its content during the
            // read. Capture a stable revision on the next foreground tick.
            return;
        }
        if !paths.iter().all(|path| can_automatically_offer_file(path)) {
            tracing::debug!(
                tab_id = tab.id,
                "Skipped a non-local automatic file clipboard offer"
            );
            record_automatic_file_sequence(sequence);
            return;
        }
        match ui.try_send_command(shellumi_remote_desktop::SessionCommand::SendFiles {
            identity,
            paths,
            paste_after_offer: false,
            clipboard_sequence: Some(sequence),
        }) {
            Ok(()) => {
                record_automatic_file_sequence(sequence);
                state.offer = Some(AutomaticRdpFileOffer {
                    sequence,
                    identity,
                    acknowledged: false,
                    paste_requested: false,
                    started: Instant::now(),
                });
                tracing::debug!(
                    tab_id = tab.id,
                    "Queued a foreground RDP file clipboard offer"
                );
            }
            Err(_) => tracing::trace!(
                tab_id = tab.id,
                "Could not queue the RDP file clipboard offer yet"
            ),
        }
    }

    fn try_submit_rd_clipboard_files(&mut self, tab_idx: usize, cx: &mut Context<Self>) -> bool {
        if self.active_tab_idx != Some(tab_idx)
            || cx
                .active_window()
                .is_none_or(|window| window.window_id() != self.clipboard_window_id)
        {
            return false;
        }
        let tab = &mut self.tabs[tab_idx];
        let Some(rd) = tab.remote_desktop_state.as_mut().filter(|rd| {
            rd.protocol == RemoteDesktopProtocol::Rdp
                && rd.status == RemoteDesktopStatus::Connected
                && rd.clipboard_enabled
                && !rd.view_only
        }) else {
            return false;
        };
        let Some(ui) = rd.ui_handle.as_ref() else {
            return false;
        };
        let Some(identity) = self
            .rd_input_controllers
            .get(&tab.id)
            .map(|controller| controller.identity())
            .filter(|identity| identity.is_transport_bound())
        else {
            return false;
        };
        use crate::native_clipboard::ClipboardFiles;
        let paths = match crate::native_clipboard::local_clipboard_file_offer() {
            Ok(ClipboardFiles::Local(paths)) => paths,
            Ok(ClipboardFiles::AlreadyRemote) => {
                self.remote_desktop_send_shortcut(
                    tab_idx,
                    shellumi_remote_desktop::RemoteShortcut::CtrlV,
                    cx,
                );
                return true;
            }
            Ok(ClipboardFiles::Empty) => return false,
            Err(reason) => {
                tracing::debug!("RDP copied file offer unavailable");
                rd.last_action_note = Some(reason.into());
                cx.notify();
                return true;
            }
        };
        let result = ui.try_send_command(shellumi_remote_desktop::SessionCommand::SendFiles {
            identity,
            paths,
            paste_after_offer: true,
            clipboard_sequence: None,
        });
        rd.last_action_note = Some(match result {
            Ok(()) => {
                crate::native_clipboard::record_automatic_file_sequence(
                    crate::native_clipboard::pasteboard_change_count(),
                );
                if let Some(state) = self.rd_auto_file_clipboards.get_mut(&tab.id) {
                    state.offer = None;
                }
                "Waiting for the remote desktop to accept the clipboard files.".into()
            }
            Err(error) => format!("Could not offer the clipboard files: {error}"),
        });
        cx.notify();
        true
    }

    pub(crate) fn remote_desktop_cancel_transfer(
        &mut self,
        tab_idx: usize,
        transfer_id: u64,
        cx: &mut Context<Self>,
    ) {
        let Some(tab_id) = self.tabs.get(tab_idx).map(|t| t.id) else {
            return;
        };
        let identity = self
            .rd_input_controllers
            .get(&tab_id)
            .map(|c| c.identity())
            .unwrap_or_default();
        if let Some(tab) = self.tabs.get_mut(tab_idx) {
            if let Some(rd) = &mut tab.remote_desktop_state {
                if let Some(ui_handle) = &rd.ui_handle {
                    match ui_handle.try_send_command(
                        shellumi_remote_desktop::SessionCommand::CancelTransfer {
                            identity,
                            transfer_id,
                        },
                    ) {
                        Ok(()) => {
                            rd.last_action_note = Some(format!(
                                "Cancellation requested for transfer #{transfer_id}"
                            ));
                        }
                        Err(e) => {
                            rd.last_action_note =
                                Some(format!("Failed to cancel transfer #{transfer_id}: {e}"));
                        }
                    }
                }
            }
        }
        cx.notify();
    }

    pub(crate) fn remote_desktop_copy_transfer_to_clipboard(
        &mut self,
        tab_idx: usize,
        transfer_id: u64,
        cx: &mut Context<Self>,
    ) {
        let Some(tab) = self.tabs.get(tab_idx) else {
            return;
        };
        if self.active_tab_idx != Some(tab_idx)
            || cx
                .active_window()
                .is_none_or(|handle| handle.window_id() != self.clipboard_window_id)
            || tab
                .remote_desktop_state
                .as_ref()
                .is_none_or(|rd| !rd.clipboard_enabled || rd.view_only)
        {
            return;
        }
        let tab_id = tab.id;
        let paths = self
            .rd_transfers
            .get(&tab_id)
            .and_then(|jobs| jobs.iter().find(|j| j.transfer_id == transfer_id))
            .and_then(|job| {
                job.target_dir.as_ref().map(|dir| {
                    job.files
                        .iter()
                        .map(|f| std::path::Path::new(dir).join(f))
                        .collect::<Vec<_>>()
                })
            });
        let Some(paths) = paths else {
            return;
        };
        let res = crate::native_clipboard::write_clipboard_files(&paths);
        if let Some(tab) = self.tabs.get_mut(tab_idx) {
            if let Some(rd) = &mut tab.remote_desktop_state {
                rd.last_action_note = Some(match res {
                    Ok(()) => format!("Copied {} downloaded file(s) to OS clipboard", paths.len()),
                    Err(e) => format!("Failed to copy files to OS clipboard: {e}"),
                });
            }
        }
        cx.notify();
    }

    pub(crate) fn remote_desktop_send_files(
        &mut self,
        tab_idx: usize,
        paths: Vec<std::path::PathBuf>,
        cx: &mut Context<Self>,
    ) {
        let Some(tab_id) = self.tabs.get(tab_idx).map(|t| t.id) else {
            return;
        };
        let identity = self
            .rd_input_controllers
            .get(&tab_id)
            .map(|c| c.identity())
            .unwrap_or_default();
        if let Some(tab) = self.tabs.get_mut(tab_idx) {
            if let Some(rd) = &mut tab.remote_desktop_state {
                if !rd.clipboard_enabled
                    || rd.view_only
                    || rd.protocol != RemoteDesktopProtocol::Rdp
                {
                    tracing::debug!(
                        tab_id,
                        "Rejected file staging outside an eligible clipboard session"
                    );
                    return;
                }
                if let Some(ui_handle) = &rd.ui_handle {
                    let count = paths.len();
                    if let Err(e) = ui_handle.try_send_command(
                        shellumi_remote_desktop::SessionCommand::SendFiles {
                            identity,
                            paths,
                            paste_after_offer: false,
                            clipboard_sequence: None,
                        },
                    ) {
                        rd.last_action_note = Some(format!("Failed to stage files: {e}"));
                    } else {
                        if let Some(state) = self.rd_auto_file_clipboards.get_mut(&tab_id) {
                            state.offer = None;
                        }
                        rd.last_action_note =
                            Some(format!("Staged {count} file(s) for remote transfer"));
                    }
                } else {
                    rd.last_action_note = Some("File transfer requires an active session".into());
                }
                cx.notify();
            }
        }
    }

    pub(crate) fn remote_desktop_choose_and_send_files(
        &mut self,
        tab_idx: usize,
        cx: &mut Context<Self>,
    ) {
        let Some(tab_id) = self.tabs.get(tab_idx).map(|t| t.id) else {
            return;
        };
        let captured_identity = self
            .rd_input_controllers
            .get(&tab_id)
            .map(|c| c.identity())
            .unwrap_or_default();
        if !captured_identity.is_transport_bound() {
            return;
        }
        let rx = cx.prompt_for_paths(gpui::PathPromptOptions {
            files: true,
            directories: false,
            multiple: true,
            prompt: Some("Select files to send to remote desktop".into()),
        });

        cx.spawn(async move |this, cx| {
            if let Ok(Ok(Some(paths))) = rx.await {
                if !paths.is_empty() {
                    let _ = this.update(cx, |app, cx| {
                        let current_identity = app
                            .rd_input_controllers
                            .get(&tab_id)
                            .map(|c| c.identity())
                            .unwrap_or_default();
                        if current_identity != captured_identity {
                            return;
                        }
                        if let Some(current_idx) = app.tabs.iter().position(|t| t.id == tab_id) {
                            app.remote_desktop_send_files(current_idx, paths, cx);
                        }
                    });
                }
            }
        })
        .detach();
    }

    pub(crate) fn remote_desktop_toggle_mute(&mut self, tab_idx: usize, cx: &mut Context<Self>) {
        let Some(tab_id) = self.tabs.get(tab_idx).map(|t| t.id) else {
            return;
        };
        let identity = self
            .rd_input_controllers
            .get(&tab_id)
            .map(|c| c.identity())
            .unwrap_or_default();
        if let Some(tab) = self.tabs.get_mut(tab_idx) {
            if let Some(rd) = &mut tab.remote_desktop_state {
                let new_muted = !rd.audio_muted;
                rd.audio_muted = new_muted;
                if let Some(ui_handle) = &rd.ui_handle {
                    let _ = ui_handle.try_send_command(
                        shellumi_remote_desktop::SessionCommand::SetAudioMute {
                            identity,
                            muted: new_muted,
                        },
                    );
                }
                rd.last_action_note = Some(if new_muted {
                    "Audio output muted".into()
                } else {
                    "Audio output unmuted".into()
                });
                cx.notify();
            }
        }
    }

    pub(crate) fn remote_desktop_set_volume(
        &mut self,
        tab_idx: usize,
        volume: u16,
        cx: &mut Context<Self>,
    ) {
        let Some(tab_id) = self.tabs.get(tab_idx).map(|t| t.id) else {
            return;
        };
        let identity = self
            .rd_input_controllers
            .get(&tab_id)
            .map(|c| c.identity())
            .unwrap_or_default();
        if let Some(tab) = self.tabs.get_mut(tab_idx) {
            if let Some(rd) = &mut tab.remote_desktop_state {
                let vol = volume.min(100);
                rd.audio_volume = vol;
                if let Some(ui_handle) = &rd.ui_handle {
                    let _ = ui_handle.try_send_command(
                        shellumi_remote_desktop::SessionCommand::SetAudioVolume {
                            identity,
                            volume: vol,
                        },
                    );
                }
                rd.last_action_note = Some(format!("Volume set to {vol}%"));
                cx.notify();
            }
        }
    }

    pub(crate) fn remote_desktop_toggle_mic_mute(
        &mut self,
        tab_idx: usize,
        cx: &mut Context<Self>,
    ) {
        let Some(tab_id) = self.tabs.get(tab_idx).map(|t| t.id) else {
            return;
        };
        let identity = self
            .rd_input_controllers
            .get(&tab_id)
            .map(|c| c.identity())
            .unwrap_or_default();
        if let Some(tab) = self.tabs.get_mut(tab_idx) {
            if let Some(rd) = &mut tab.remote_desktop_state {
                let new_muted = !rd.mic_muted;
                rd.mic_muted = new_muted;
                if let Some(ui_handle) = &rd.ui_handle {
                    let _ = ui_handle.try_send_command(
                        shellumi_remote_desktop::SessionCommand::SetMicrophoneMute {
                            identity,
                            muted: new_muted,
                        },
                    );
                }
                rd.last_action_note = Some(if new_muted {
                    "Microphone muted".into()
                } else {
                    "Microphone unmuted".into()
                });
                cx.notify();
            }
        }
    }

    pub(crate) fn remote_desktop_set_mic_volume(
        &mut self,
        tab_idx: usize,
        volume: u16,
        cx: &mut Context<Self>,
    ) {
        let Some(tab_id) = self.tabs.get(tab_idx).map(|t| t.id) else {
            return;
        };
        let identity = self
            .rd_input_controllers
            .get(&tab_id)
            .map(|c| c.identity())
            .unwrap_or_default();
        if let Some(tab) = self.tabs.get_mut(tab_idx) {
            if let Some(rd) = &mut tab.remote_desktop_state {
                let vol = volume.min(100);
                rd.mic_volume = vol;
                if let Some(ui_handle) = &rd.ui_handle {
                    let _ = ui_handle.try_send_command(
                        shellumi_remote_desktop::SessionCommand::SetMicrophoneVolume {
                            identity,
                            volume: vol,
                        },
                    );
                }
                rd.last_action_note = Some(format!("Microphone gain set to {vol}%"));
                cx.notify();
            }
        }
    }

    pub(crate) fn remote_desktop_request_resize(
        &mut self,
        tab_idx: usize,
        width: u32,
        height: u32,
        cx: &mut Context<Self>,
    ) {
        let Some(tab) = self.tabs.get(tab_idx) else {
            return;
        };
        let Some(rd) = tab.remote_desktop_state.as_ref() else {
            return;
        };
        let tab_id = tab.id;
        let conn_gen = rd.connection_generation;
        let layout_gen = self.layout_epoch;

        let unavailable = if rd.protocol != RemoteDesktopProtocol::Rdp {
            Some("Remote resolution presets require an RDP session.")
        } else if rd.ui_handle.is_none() || rd.status != RemoteDesktopStatus::Connected {
            Some("Connect to the remote computer before changing its resolution.")
        } else if rd.view_only {
            Some("Display resizing is unavailable in view-only mode.")
        } else if !rd.display_control_ready {
            Some("Server display resizing is unavailable.")
        } else {
            None
        };
        if let Some(reason) = unavailable {
            tracing::debug!(tab_id, reason, "Rejected a remote resolution preset");
            if let Some(rd) = self.tabs[tab_idx].remote_desktop_state.as_mut() {
                rd.last_action_note = Some(reason.into());
                cx.notify();
            }
            return;
        }

        let Some(target) =
            Self::compute_legal_rdp_resize(width as f32, height as f32, rd.max_monitor_area)
        else {
            return;
        };

        if let Some(rd) = self.tabs[tab_idx].remote_desktop_state.as_mut() {
            rd.dynamic_resize_enabled = false;
        }
        tracing::debug!(
            tab_id,
            width = target.0,
            height = target.1,
            "Selected fixed RDP resolution"
        );
        let next_req = {
            let entry = self.rd_resize_state.entry(tab_id).or_default();
            if entry.connection_generation != conn_gen {
                entry.reset_for_connection(conn_gen);
            }
            entry.cancel_automatic();
            match entry.request_resize(target, layout_gen, crate::ResizeOrigin::Preset) {
                crate::ResizeRequestOutcome::DispatchNow => {
                    entry.take_ready_to_dispatch(layout_gen, false)
                }
                _ => None,
            }
        };
        if let Some(req) = next_req {
            let session_key = crate::RemoteSessionKey {
                tab_id,
                connection_generation: conn_gen,
            };
            self.dispatch_rd_resize(session_key, req, cx);
        }
        cx.notify();
    }

    fn try_send_remote_resize(
        &mut self,
        tab_idx: usize,
        width: u32,
        height: u32,
        cx: &mut Context<Self>,
    ) -> Result<(), String> {
        let Some(tab_id) = self.tabs.get(tab_idx).map(|t| t.id) else {
            return Err("Remote desktop tab no longer exists".into());
        };
        let identity = self
            .rd_input_controllers
            .get(&tab_id)
            .map(|c| c.identity())
            .unwrap_or_default();
        let Some(tab) = self.tabs.get_mut(tab_idx) else {
            return Err("Remote desktop tab no longer exists".into());
        };
        let Some(rd) = &mut tab.remote_desktop_state else {
            return Err("Remote desktop state missing".into());
        };
        let ui_handle = rd
            .ui_handle
            .as_ref()
            .ok_or("Remote desktop transport is closed")?;
        ui_handle
            .try_send_command(shellumi_remote_desktop::SessionCommand::RequestResize {
                identity,
                width,
                height,
            })
            .map_err(|e| e.to_string())?;
        rd.last_action_note = Some(format!("Requested resolution resize to {width}×{height}"));
        cx.notify();
        Ok(())
    }

    pub(crate) fn can_change_remote_desktop_share(&self, tab_id: u64) -> bool {
        let Some(tab) = self
            .active_tab_idx
            .and_then(|idx| self.tabs.get(idx))
            .filter(|tab| tab.id == tab_id)
        else {
            return false;
        };
        self.page.is_none()
            && self.unlock_vault_modal.is_none()
            && !self.shared_rdp_selections.contains_key(&tab_id)
            && tab
                .panes
                .iter()
                .all(|pane| pane.host_id.is_none() || pane.vault_id == self.active_vault_id)
            && tab.remote_desktop_state.as_ref().is_some_and(|rd| {
                rd.protocol == RemoteDesktopProtocol::Rdp
                    && !rd.view_only
                    && rd.drive_name.is_none()
                    && !matches!(
                        rd.status,
                        RemoteDesktopStatus::Connecting | RemoteDesktopStatus::Reconnecting { .. }
                    )
            })
    }

    pub(crate) fn remote_desktop_can_reconnect_with_folder(&self, tab_id: u64) -> bool {
        self.can_change_remote_desktop_share(tab_id)
            && self
                .tabs
                .iter()
                .find(|tab| tab.id == tab_id)
                .is_some_and(|tab| {
                    tab.remote_desktop_state.as_ref().is_some_and(|rd| {
                        rd.status == RemoteDesktopStatus::Connected && rd.shared_folder.is_some()
                    })
                })
    }

    pub(crate) fn remote_desktop_reconnect_with_folder(
        &mut self,
        tab_id: u64,
        window: &Window,
        cx: &mut Context<Self>,
    ) {
        if !self.remote_desktop_can_reconnect_with_folder(tab_id) {
            return;
        }
        if let Some(tab_idx) = self.tabs.iter().position(|tab| tab.id == tab_id) {
            tracing::debug!(
                tab_id,
                "Reopening RDP session with the explicitly selected folder"
            );
            self.close_rd_menu(cx);
            self.remote_desktop_disconnect(tab_idx, cx);
            self.remote_desktop_reconnect(tab_idx, window, cx);
        }
    }

    pub(crate) fn remote_desktop_shared_folder_status(&self, tab_id: u64) -> String {
        let Some(rd) = self
            .tabs
            .iter()
            .find(|tab| tab.id == tab_id)
            .and_then(|tab| tab.remote_desktop_state.as_ref())
        else {
            return String::new();
        };
        if rd.protocol != RemoteDesktopProtocol::Rdp {
            return "Folder redirection is available only for RDP.".into();
        }
        if self.shared_rdp_selections.contains_key(&tab_id) {
            return "Folder redirection is unavailable for shared-vault RDP.".into();
        }
        let Some(path) = &rd.shared_folder else {
            return "No local folder shared.".into();
        };
        let path = path.display();
        if rd.drive_mounted {
            format!(r"{path} · Read-only. On remote Windows, open \\tsclient\Shellumi.")
        } else if rd.drive_name.is_some() {
            format!(
                r"{path} · Not mounted yet. If the server permits drive redirection, open \\tsclient\Shellumi if available."
            )
        } else {
            format!("{path} · Read-only on the next manual connection. If connected, choose Reconnect with folder to share.")
        }
    }

    pub(crate) fn remote_desktop_choose_shared_folder(
        &mut self,
        tab_id: u64,
        cx: &mut Context<Self>,
    ) {
        if !self.can_change_remote_desktop_share(tab_id) {
            self.remote_desktop_share_note(tab_id, "Disconnect before changing a share. Folder redirection requires interactive, personal RDP.", cx);
            return;
        }
        let Some(generation) = self
            .tabs
            .iter()
            .find(|tab| tab.id == tab_id)
            .and_then(|tab| tab.remote_desktop_state.as_ref())
            .map(|rd| rd.connection_generation)
        else {
            return;
        };
        let vault = self.active_vault_id.clone();
        let rx = cx.prompt_for_paths(gpui::PathPromptOptions {
            files: false,
            directories: true,
            multiple: false,
            prompt: Some(
                "Choose one local folder to share read-only on the next connection".into(),
            ),
        });
        cx.spawn(async move |entity, cx| {
            let path = match rx.await {
                Ok(Ok(Some(mut paths))) if paths.len() == 1 => paths.remove(0),
                Ok(Err(_)) => {
                    tracing::warn!("Could not open the RDP folder picker");
                    let _ = entity.update(cx, |app, cx| app.remote_desktop_share_note(tab_id, "Could not open the local folder picker.", cx));
                    return;
                }
                _ => return,
            };
            let folder = cx.background_executor().spawn(async move {
                shellumi_rdp::validate_shared_folder(&path)
            }).await;
            let _ = entity.update(cx, |app, cx| {
                if app.active_vault_id != vault || !app.can_change_remote_desktop_share(tab_id) {
                    return;
                }
                let Some(rd) = app.tabs.iter_mut().find(|tab| tab.id == tab_id)
                    .and_then(|tab| tab.remote_desktop_state.as_mut()).filter(|rd| rd.connection_generation == generation)
                else { return };
                match folder {
                    Ok(folder) => {
                        rd.shared_folder = Some(folder);
                        rd.last_action_note = Some("Read-only folder selected for the next manual connection.".into());
                    }
                    Err(error) => {
                        tracing::warn!(tab_id, kind = ?error.kind(), "Rejected an unavailable or invalid RDP share root");
                        rd.last_action_note = Some("Choose an existing local folder, not an entire drive.".into());
                    }
                }
                cx.notify();
            });
        }).detach();
    }

    pub(crate) fn remote_desktop_clear_shared_folder(
        &mut self,
        tab_id: u64,
        cx: &mut Context<Self>,
    ) {
        if !self.can_change_remote_desktop_share(tab_id) {
            self.remote_desktop_share_note(
                tab_id,
                "Disconnect before clearing a live folder share.",
                cx,
            );
            return;
        }
        if let Some(rd) = self
            .tabs
            .iter_mut()
            .find(|tab| tab.id == tab_id)
            .and_then(|tab| tab.remote_desktop_state.as_mut())
        {
            rd.shared_folder = None;
        }
        self.remote_desktop_share_note(
            tab_id,
            "No local folder will be shared on the next connection.",
            cx,
        );
    }

    fn remote_desktop_share_note(&mut self, tab_id: u64, message: &str, cx: &mut Context<Self>) {
        if let Some(rd) = self
            .tabs
            .iter_mut()
            .find(|tab| tab.id == tab_id)
            .and_then(|tab| tab.remote_desktop_state.as_mut())
        {
            rd.last_action_note = Some(message.into());
            cx.notify();
        }
    }

    /// Compute a legal RDP display resolution from measured viewport dimensions,
    /// clamping against backend limits, preserving aspect ratio under `max_monitor_area`,
    /// and aligning width to an even number.
    pub(crate) fn compute_legal_rdp_resize(
        viewport_w: f32,
        viewport_h: f32,
        max_area: Option<u64>,
    ) -> Option<(u32, u32)> {
        if !viewport_w.is_finite()
            || !viewport_h.is_finite()
            || viewport_w <= 0.0
            || viewport_h <= 0.0
        {
            return None;
        }
        let mut w = (viewport_w.floor() as u32).clamp(200, 8192);
        let mut h = (viewport_h.floor() as u32).clamp(200, 8192);

        if let Some(area_cap) = max_area {
            let area = (w as u64) * (h as u64);
            if area > area_cap && area_cap >= 200 * 200 {
                let scale = ((area_cap as f64) / (area as f64)).sqrt();
                w = ((w as f64 * scale).floor() as u32).clamp(200, 8192);
                h = ((h as f64 * scale).floor() as u32).clamp(200, 8192);
            }
        }

        // RDP requires even width
        w &= !1;
        if w < 200 {
            w = 200;
        }
        Some((w, h))
    }

    /// Advance `layout_epoch`, clear stale remote-desktop canvas measurements,
    /// and invalidate geometry-dependent pending resize state whenever container
    /// geometry or workspace visibility changes.
    pub(crate) fn invalidate_layout(&mut self) {
        Self::invalidate_layout_state_all(
            &mut self.layout_epoch,
            &mut self.rd_canvas_measurements,
            &mut self.rd_resize_state,
        );
    }

    pub(crate) fn invalidate_layout_state_all(
        layout_epoch: &mut u64,
        measurements: &mut std::collections::HashMap<u64, crate::CanvasMeasurement>,
        resize_states: &mut std::collections::HashMap<u64, crate::RdAutoResizeState>,
    ) {
        *layout_epoch = layout_epoch.wrapping_add(1);
        measurements.clear();
        for state in resize_states.values_mut() {
            state.invalidate_layout(*layout_epoch);
        }
    }

    /// Schedule a debounced automatic resize for an active RDP session when its
    /// measured canvas viewport changes.
    pub(crate) fn schedule_rd_auto_resize(&mut self, tab_id: u64, cx: &mut Context<Self>) {
        let Some(tab) = self.tabs.iter().find(|t| t.id == tab_id) else {
            return;
        };
        let Some(rd) = tab.remote_desktop_state.as_ref() else {
            return;
        };
        if rd.protocol != RemoteDesktopProtocol::Rdp
            || !rd.dynamic_resize_enabled
            || rd.view_only
            || !rd.display_control_ready
            || rd.status != RemoteDesktopStatus::Connected
        {
            return;
        }
        let Some(measurement) = self
            .rd_canvas_measurements
            .get(&tab_id)
            .filter(|m| m.tab_id == tab_id && m.layout_epoch == self.layout_epoch)
        else {
            return;
        };
        let Some(target) = Self::compute_legal_rdp_resize(
            f32::from(measurement.viewport.size.width),
            f32::from(measurement.viewport.size.height),
            rd.max_monitor_area,
        ) else {
            return;
        };

        let conn_gen = rd.connection_generation;
        let layout_gen = measurement.layout_epoch;
        let entry = self.rd_resize_state.entry(tab_id).or_default();
        if entry.connection_generation != conn_gen {
            entry.reset_for_connection(conn_gen);
        }
        let crate::ResizeRequestOutcome::Debounced {
            debounce_gen,
            auto_cancel_gen,
        } = entry.request_resize(target, layout_gen, crate::ResizeOrigin::Automatic)
        else {
            return;
        };
        let session_key = crate::RemoteSessionKey {
            tab_id,
            connection_generation: conn_gen,
        };

        cx.spawn(async move |this, cx| {
            cx.background_executor()
                .timer(std::time::Duration::from_millis(200))
                .await;
            let _ = this.update(cx, |app, cx| {
                let Some(tab) = app.tabs.iter().find(|t| t.id == session_key.tab_id) else {
                    return;
                };
                let Some(rd) = tab.remote_desktop_state.as_ref() else {
                    return;
                };
                if rd.connection_generation != session_key.connection_generation
                    || rd.status != RemoteDesktopStatus::Connected
                    || !rd.dynamic_resize_enabled
                    || !rd.display_control_ready
                    || rd.view_only
                {
                    return;
                }
                let dynamic_enabled = rd.dynamic_resize_enabled;
                let current_epoch = app.layout_epoch;
                if current_epoch != layout_gen
                    || !app
                        .rd_canvas_measurements
                        .get(&session_key.tab_id)
                        .is_some_and(|m| m.layout_epoch == current_epoch)
                {
                    return;
                }
                let next_req = {
                    let Some(state) = app.rd_resize_state.get_mut(&session_key.tab_id) else {
                        return;
                    };
                    if state.connection_generation != session_key.connection_generation
                        || state.auto_cancel_generation != auto_cancel_gen
                        || state.debounce_generation != debounce_gen
                        || state.layout_generation != current_epoch
                        || state.in_flight.is_some()
                    {
                        return;
                    }
                    state.take_ready_to_dispatch(current_epoch, dynamic_enabled)
                };
                if let Some(req) = next_req {
                    app.dispatch_rd_resize(session_key, req, cx);
                }
            });
        })
        .detach();
    }

    fn dispatch_rd_resize(
        &mut self,
        session_key: crate::RemoteSessionKey,
        req: crate::PendingResizeRequest,
        cx: &mut Context<Self>,
    ) {
        let Some(tab_idx) = self.tabs.iter().position(|t| t.id == session_key.tab_id) else {
            if let Some(state) = self.rd_resize_state.get_mut(&session_key.tab_id) {
                state.fail_dispatch(req.request_id, "Remote desktop tab closed".into());
            }
            return;
        };
        let is_visible = self.page.is_none() && self.active_tab_idx == Some(tab_idx);
        let has_fresh_measurement = self
            .rd_canvas_measurements
            .get(&session_key.tab_id)
            .is_some_and(|m| m.layout_epoch == self.layout_epoch);
        let Some(rd) = self.tabs[tab_idx].remote_desktop_state.as_ref() else {
            if let Some(state) = self.rd_resize_state.get_mut(&session_key.tab_id) {
                state.fail_dispatch(req.request_id, "Remote desktop state missing".into());
            }
            return;
        };
        let cancel_gen_valid = req.origin != crate::ResizeOrigin::Automatic
            || self
                .rd_resize_state
                .get(&session_key.tab_id)
                .is_some_and(|s| s.auto_cancel_generation == req.auto_cancel_generation);
        if rd.connection_generation != session_key.connection_generation
            || rd.status != RemoteDesktopStatus::Connected
            || !rd.display_control_ready
            || rd.view_only
            || (req.origin != crate::ResizeOrigin::Preset
                && (req.layout_generation != self.layout_epoch
                    || !has_fresh_measurement
                    || !is_visible))
            || !cancel_gen_valid
            || (req.origin == crate::ResizeOrigin::Automatic && !rd.dynamic_resize_enabled)
        {
            if let Some(state) = self.rd_resize_state.get_mut(&session_key.tab_id) {
                state.fail_dispatch(
                    req.request_id,
                    "Session or layout no longer eligible for resize".into(),
                );
            }
            return;
        }
        let target = req.dimensions;
        let req_id = req.request_id;
        // Reactivation can legitimately take several seconds. Never start
        // another negotiation while the previous one is unacknowledged.
        let backoff_ms = 10_000u64;
        tracing::debug!(
            tab_id = session_key.tab_id,
            connection_generation = session_key.connection_generation,
            request_id = req_id,
            origin = ?req.origin,
            width = target.0,
            height = target.1,
            "Dispatching RDP display resize"
        );
        if let Err(err) = self.try_send_remote_resize(tab_idx, target.0, target.1, cx) {
            let next_req = {
                let dynamic_enabled = self
                    .tabs
                    .get(tab_idx)
                    .and_then(|t| t.remote_desktop_state.as_ref())
                    .map(|r| r.dynamic_resize_enabled)
                    .unwrap_or(false);
                if let Some(state) = self.rd_resize_state.get_mut(&session_key.tab_id) {
                    state.fail_dispatch(req_id, err.clone());
                    // Do not immediately spin on channel failure; leave desired for next trigger.
                    let _ = dynamic_enabled;
                }
                None::<crate::PendingResizeRequest>
            };
            let _ = next_req;
            tracing::warn!(
                tab_id = session_key.tab_id,
                request_id = req_id,
                error = %err,
                "Failed to enqueue RDP display resize"
            );
            return;
        }

        cx.spawn(async move |this, cx| {
            cx.background_executor()
                .timer(std::time::Duration::from_millis(backoff_ms))
                .await;
            let _ = this.update(cx, |app, cx| {
                let Some(rd) = app
                    .tabs
                    .iter()
                    .find(|t| t.id == session_key.tab_id)
                    .and_then(|t| t.remote_desktop_state.as_ref())
                else {
                    return;
                };
                if rd.connection_generation != session_key.connection_generation
                    || rd.status != RemoteDesktopStatus::Connected
                {
                    return;
                }
                let current_epoch = app.layout_epoch;
                let dynamic_enabled = rd.dynamic_resize_enabled;
                let Some(state) = app.rd_resize_state.get_mut(&session_key.tab_id) else {
                    return;
                };
                if state.connection_generation != session_key.connection_generation
                    || state.in_flight.map(|r| r.request_id) != Some(req_id)
                {
                    return;
                }
                let _ = state.timeout_request(req_id, current_epoch, dynamic_enabled);
                tracing::warn!(
                    tab_id = session_key.tab_id,
                    request_id = req_id,
                    width = target.0,
                    height = target.1,
                    "RDP resize acknowledgement timed out; further resizing paused"
                );
                if let Some(rd) = app
                    .tabs
                    .iter_mut()
                    .find(|t| t.id == session_key.tab_id)
                    .and_then(|t| t.remote_desktop_state.as_mut())
                {
                    rd.dynamic_resize_enabled = false;
                    rd.last_action_note = Some(
                        "Resize unconfirmed. Reconnect if the remote screen is frozen.".into(),
                    );
                }
                cx.notify();
            });
        })
        .detach();
    }

    pub(crate) fn handle_rd_resize_acknowledged(
        &mut self,
        session_key: crate::RemoteSessionKey,
        size: (u32, u32),
        cx: &mut Context<Self>,
    ) {
        let was_waiting = self
            .rd_resize_state
            .get(&session_key.tab_id)
            .is_some_and(|state| state.in_flight.is_some() || state.settling_after_timeout);
        let dynamic_enabled = self
            .tabs
            .iter()
            .find(|t| t.id == session_key.tab_id)
            .and_then(|t| t.remote_desktop_state.as_ref())
            .map(|rd| rd.dynamic_resize_enabled)
            .unwrap_or(false);
        let current_epoch = self.layout_epoch;
        let next = {
            let Some(state) = self.rd_resize_state.get_mut(&session_key.tab_id) else {
                return;
            };
            if state.connection_generation != session_key.connection_generation {
                return;
            }
            state.acknowledge(size, current_epoch, dynamic_enabled)
        };
        if was_waiting
            && self
                .rd_resize_state
                .get(&session_key.tab_id)
                .is_some_and(|state| state.in_flight.is_none() && !state.settling_after_timeout)
        {
            if let Some(rd) = self
                .tabs
                .iter_mut()
                .find(|t| t.id == session_key.tab_id)
                .and_then(|t| t.remote_desktop_state.as_mut())
            {
                rd.last_action_note = Some(format!("Resolution confirmed: {}×{}", size.0, size.1));
            }
            cx.notify();
        }
        if let Some(next_req) = next {
            self.dispatch_rd_resize(session_key, next_req, cx);
        }
    }

    /// Toggle automatic dynamic display resizing for an RDP session.
    pub(crate) fn remote_desktop_toggle_dynamic_resize(
        &mut self,
        tab_id: u64,
        cx: &mut Context<Self>,
    ) {
        let Some(rd) = self
            .tabs
            .iter_mut()
            .find(|t| t.id == tab_id)
            .and_then(|t| t.remote_desktop_state.as_mut())
        else {
            return;
        };
        if self
            .rd_resize_state
            .get(&tab_id)
            .is_some_and(|state| state.settling_after_timeout)
        {
            rd.last_action_note =
                Some("Waiting for prior resize; reconnect if the screen is frozen.".into());
            cx.notify();
            return;
        }
        rd.dynamic_resize_enabled = !rd.dynamic_resize_enabled;
        let enabled = rd.dynamic_resize_enabled;
        rd.last_action_note = Some(if enabled {
            "Automatic viewport resizing enabled".into()
        } else {
            "Automatic viewport resizing disabled (manual Match Viewport still available)".into()
        });
        if !enabled {
            if let Some(state) = self.rd_resize_state.get_mut(&tab_id) {
                state.cancel_automatic();
            }
        }
        cx.notify();
        if enabled {
            self.schedule_rd_auto_resize(tab_id, cx);
        }
    }

    /// Manually resize the remote desktop to match the measured GPUI viewport,
    /// even when automatic dynamic resizing is disabled.
    pub(crate) fn remote_desktop_match_viewport(&mut self, tab_id: u64, cx: &mut Context<Self>) {
        let Some(tab) = self.tabs.iter().find(|t| t.id == tab_id) else {
            return;
        };
        let Some(rd) = tab.remote_desktop_state.as_ref() else {
            return;
        };
        if rd.protocol != RemoteDesktopProtocol::Rdp
            || rd.view_only
            || !rd.display_control_ready
            || rd.status != RemoteDesktopStatus::Connected
        {
            return;
        }
        let Some(measurement) = self
            .rd_canvas_measurements
            .get(&tab_id)
            .filter(|m| m.tab_id == tab_id && m.layout_epoch == self.layout_epoch)
        else {
            return;
        };
        let Some(target) = Self::compute_legal_rdp_resize(
            f32::from(measurement.viewport.size.width),
            f32::from(measurement.viewport.size.height),
            rd.max_monitor_area,
        ) else {
            return;
        };
        let conn_gen = rd.connection_generation;
        let dynamic_enabled = rd.dynamic_resize_enabled;
        let layout_gen = measurement.layout_epoch;
        let next_req = {
            let entry = self.rd_resize_state.entry(tab_id).or_default();
            if entry.connection_generation != conn_gen {
                entry.reset_for_connection(conn_gen);
            }
            match entry.request_resize(target, layout_gen, crate::ResizeOrigin::Manual) {
                crate::ResizeRequestOutcome::DispatchNow => {
                    entry.take_ready_to_dispatch(layout_gen, dynamic_enabled)
                }
                _ => None,
            }
        };
        if let Some(req) = next_req {
            let session_key = crate::RemoteSessionKey {
                tab_id,
                connection_generation: conn_gen,
            };
            self.dispatch_rd_resize(session_key, req, cx);
        }
    }

    /// Request a remote desktop resize using *only* the validated GPUI `CanvasMeasurement`.
    #[allow(dead_code)]
    pub(crate) fn request_measured_remote_resize(&mut self, tab_id: u64, cx: &mut Context<Self>) {
        self.remote_desktop_match_viewport(tab_id, cx);
    }

    pub(crate) fn ensure_rd_focus_handle(
        &mut self,
        tab_id: u64,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) -> FocusHandle {
        if let Some(fh) = self.rd_focus_handles.get(&tab_id) {
            return fh.clone();
        }
        let fh = cx.focus_handle();
        cx.on_focus_out(&fh, window, move |app, _event, _window, cx| {
            app.remote_desktop_release_all_for_tab(tab_id);
            cx.notify();
        })
        .detach();
        cx.observe_window_activation(window, move |app, window, cx| {
            if !window.is_window_active() {
                app.remote_desktop_release_all_for_tab(tab_id);
                cx.notify();
            } else if app
                .active_tab_idx
                .and_then(|i| app.tabs.get(i))
                .is_some_and(|tab| tab.id == tab_id)
            {
                app.poll_active_rd_file_clipboard(cx);
            }
        })
        .detach();
        if cfg!(any(target_os = "windows", target_os = "macos"))
            && self
                .tabs
                .iter()
                .find(|tab| tab.id == tab_id)
                .and_then(|tab| tab.remote_desktop_state.as_ref())
                .is_some_and(|rd| rd.protocol == RemoteDesktopProtocol::Rdp)
        {
            self.rd_auto_file_clipboards.insert(
                tab_id,
                AutomaticRdpFileClipboard {
                    baseline: crate::native_clipboard::pasteboard_change_count(),
                    ..Default::default()
                },
            );
            if self.rd_file_clipboard_watch.is_none() {
                self.rd_file_clipboard_watch = Some(cx.spawn(async move |app, cx| loop {
                    cx.background_executor()
                        .timer(Duration::from_millis(160))
                        .await;
                    if app
                        .update(cx, |app, cx| app.poll_active_rd_file_clipboard(cx))
                        .is_err()
                    {
                        break;
                    }
                }));
            }
        }
        self.rd_focus_handles.insert(tab_id, fh.clone());
        fh
    }

    pub(crate) fn rd_canvas_transform_for_tab(
        &self,
        tab_id: u64,
    ) -> Option<shellumi_remote_desktop::CanvasTransform> {
        let tab = self.tabs.iter().find(|t| t.id == tab_id)?;
        let rd = tab.remote_desktop_state.as_ref()?;
        let m = self
            .rd_canvas_measurements
            .get(&tab_id)
            .filter(|m| m.tab_id == tab_id && m.layout_epoch == self.layout_epoch)?;
        let img = rd.render_image.as_ref()?;
        let sz = img.size(0);
        let fw = (sz.width.0.max(0) as u32).max(1);
        let fh = (sz.height.0.max(0) as u32).max(1);
        let mode = match rd.scale_mode {
            RemoteDesktopScaleMode::Fit => shellumi_remote_desktop::ScaleMode::Fit,
            RemoteDesktopScaleMode::Original => shellumi_remote_desktop::ScaleMode::Original,
            RemoteDesktopScaleMode::Fill => shellumi_remote_desktop::ScaleMode::Fill,
        };
        let pan = self.rd_pan_state.get(&tab_id).copied().unwrap_or_default();
        shellumi_remote_desktop::CanvasTransform::new(
            (
                f64::from(f32::from(m.viewport.origin.x)),
                f64::from(f32::from(m.viewport.origin.y)),
            ),
            (
                f64::from(f32::from(m.viewport.size.width)),
                f64::from(f32::from(m.viewport.size.height)),
            ),
            (fw, fh),
            mode,
            (pan.x, pan.y),
        )
    }

    fn dispatch_rd_inputs(
        &mut self,
        tab_id: u64,
        inputs: Vec<shellumi_remote_desktop::RemoteInput>,
    ) {
        if inputs.is_empty() {
            return;
        }
        let envelopes: Vec<_> = if let Some(ctrl) = self.rd_input_controllers.get_mut(&tab_id) {
            inputs
                .into_iter()
                .map(|input| ctrl.wrap_envelope(input))
                .collect()
        } else {
            return;
        };
        let Some(tab) = self.tabs.iter_mut().find(|t| t.id == tab_id) else {
            return;
        };
        let Some(rd) = tab.remote_desktop_state.as_mut() else {
            return;
        };
        let Some(ui_handle) = rd.ui_handle.as_ref() else {
            return;
        };
        for env in envelopes {
            match ui_handle
                .try_send_command(shellumi_remote_desktop::SessionCommand::InputEnvelope(env))
            {
                Ok(()) => {
                    if let Some(ctrl) = self.rd_input_controllers.get_mut(&tab_id) {
                        ctrl.counters.enqueued += 1;
                    }
                }
                Err(err) => {
                    if let Some(ctrl) = self.rd_input_controllers.get_mut(&tab_id) {
                        ctrl.counters.queue_full_errors += 1;
                        ctrl.counters.last_error_category = Some(err.clone());
                        match ui_handle
                            .request_recovery(ctrl.identity(), "Command queue admission failure")
                        {
                            Ok(ticket) if ctrl.install_recovery(&ticket) => {}
                            Ok(_) => {
                                ctrl.block_recovery("Recovery ticket could not be installed");
                                tracing::error!("Input recovery ticket could not be installed");
                            }
                            Err(error) => {
                                ctrl.block_recovery(&error);
                                tracing::warn!(%error, "Input recovery rejected");
                            }
                        }
                    }
                    rd.last_action_note = Some(format!("Input recovery triggered: {err}"));
                    break;
                }
            }
        }
    }

    pub(crate) fn remote_desktop_release_all_for_tab(&mut self, tab_id: u64) {
        if let Some(offer) = self
            .rd_auto_file_clipboards
            .get_mut(&tab_id)
            .and_then(|state| state.offer.as_mut())
        {
            offer.paste_requested = false;
        }
        let releases = if let Some(ctrl) = self.rd_input_controllers.get_mut(&tab_id) {
            ctrl.focused = false;
            ctrl.release_all()
        } else {
            Vec::new()
        };
        self.dispatch_rd_inputs(tab_id, releases);
    }

    pub(crate) fn remote_desktop_handle_mouse_down(
        &mut self,
        tab_id: u64,
        event: &gpui::MouseDownEvent,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        let fh = self.ensure_rd_focus_handle(tab_id, window, cx);
        window.focus(&fh);
        self.poll_active_rd_file_clipboard(cx);
        window.prevent_default();
        tracing::trace!(
            tab_id,
            focused = fh.is_focused(window),
            "Remote desktop mouse-down received"
        );

        let button = match gpui_button_to_domain(event.button) {
            Some(b) => b,
            None => return,
        };
        let tx = self.rd_canvas_transform_for_tab(tab_id);
        let (win_x, win_y) = (event.position.x.to_f64(), event.position.y.to_f64());

        let result = {
            let Some(ctrl) = self.rd_input_controllers.get_mut(&tab_id) else {
                return;
            };
            ctrl.on_pointer_down(button, win_x, win_y, tx.as_ref())
        };
        if let Ok(inputs) = result {
            self.dispatch_rd_inputs(tab_id, inputs);
        }
    }

    pub(crate) fn remote_desktop_handle_mouse_up(
        &mut self,
        tab_id: u64,
        event: &gpui::MouseUpEvent,
        _cx: &mut Context<Self>,
    ) {
        let button = match gpui_button_to_domain(event.button) {
            Some(b) => b,
            None => return,
        };
        let tx = self.rd_canvas_transform_for_tab(tab_id);
        let (win_x, win_y) = (event.position.x.to_f64(), event.position.y.to_f64());

        let result = {
            let Some(ctrl) = self.rd_input_controllers.get_mut(&tab_id) else {
                return;
            };
            ctrl.on_pointer_up(button, win_x, win_y, tx.as_ref())
        };
        if let Ok(inputs) = result {
            self.dispatch_rd_inputs(tab_id, inputs);
        }
    }

    pub(crate) fn remote_desktop_handle_mouse_move(
        &mut self,
        tab_id: u64,
        event: &gpui::MouseMoveEvent,
        _cx: &mut Context<Self>,
    ) {
        let tx = self.rd_canvas_transform_for_tab(tab_id);
        let (win_x, win_y) = (event.position.x.to_f64(), event.position.y.to_f64());

        let result = {
            let Some(ctrl) = self.rd_input_controllers.get_mut(&tab_id) else {
                return;
            };
            ctrl.on_pointer_move(win_x, win_y, tx.as_ref())
        };
        if let Ok(inputs) = result {
            self.dispatch_rd_inputs(tab_id, inputs);
        }
    }

    pub(crate) fn remote_desktop_handle_scroll_wheel(
        &mut self,
        tab_id: u64,
        event: &gpui::ScrollWheelEvent,
        cx: &mut Context<Self>,
    ) {
        let tx = self.rd_canvas_transform_for_tab(tab_id);
        let (win_x, win_y) = (event.position.x.to_f64(), event.position.y.to_f64());
        let (dx, dy, is_pixels) = match event.delta {
            gpui::ScrollDelta::Pixels(pt) => (pt.x.to_f64(), pt.y.to_f64(), true),
            gpui::ScrollDelta::Lines(pt) => (f64::from(pt.x), f64::from(pt.y), false),
        };

        let pan_locally = event.modifiers.shift
            && self
                .tabs
                .iter()
                .find(|tab| tab.id == tab_id)
                .and_then(|tab| tab.remote_desktop_state.as_ref())
                .is_some_and(|rd| rd.scale_mode == RemoteDesktopScaleMode::Original);
        if let Some(tx) = tx.as_ref().filter(|_| pan_locally) {
            let pan = self.rd_pan_state.entry(tab_id).or_default();
            let pixels_per_unit = if is_pixels { 1.0 } else { 32.0 };
            let next = shellumi_remote_desktop::PanState {
                x: pan.x - dx * pixels_per_unit,
                y: pan.y - dy * pixels_per_unit,
            }
            .clamped(tx.viewport_size, tx.frame_size);
            if *pan != next {
                *pan = next;
                cx.notify();
            }
            return;
        }

        let result = {
            let Some(ctrl) = self.rd_input_controllers.get_mut(&tab_id) else {
                return;
            };
            ctrl.on_scroll(win_x, win_y, dx, dy, is_pixels, tx.as_ref())
        };
        if let Ok(inputs) = result {
            self.dispatch_rd_inputs(tab_id, inputs);
        }
    }

    pub(crate) fn remote_desktop_handle_key_down(
        &mut self,
        tab_id: u64,
        event: &gpui::KeyDownEvent,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        tracing::trace!(tab_id, "Remote desktop key-down received");
        let ks = &event.keystroke;
        // Explicit local escape-focus chord: Ctrl+Alt+Escape releases remote keyboard capture
        if ks.key == "escape" && ks.modifiers.control && ks.modifiers.alt {
            self.remote_desktop_release_all_for_tab(tab_id);
            window.focus(&self.focus);
            if let Some(tab) = self.tabs.iter_mut().find(|t| t.id == tab_id) {
                if let Some(rd) = &mut tab.remote_desktop_state {
                    rd.last_action_note = Some("Released remote keyboard focus".into());
                }
            }
            cx.notify();
            return;
        }

        // macOS convenience mapping for Cmd+C/V/X/A/Z and Shift+Cmd+Z when enabled
        if self.rd_keyboard_mapping
            == shellumi_remote_desktop::KeyboardMappingMode::MacToWindowsLinux
            && ks.modifiers.platform
            && !ks.modifiers.control
            && !ks.modifiers.alt
        {
            let shortcut = match (ks.key.as_str(), ks.modifiers.shift) {
                ("c", false) => Some(shellumi_remote_desktop::RemoteShortcut::CtrlC),
                ("v", false) => Some(shellumi_remote_desktop::RemoteShortcut::CtrlV),
                ("x", false) => Some(shellumi_remote_desktop::RemoteShortcut::CtrlX),
                ("a", false) => Some(shellumi_remote_desktop::RemoteShortcut::CtrlA),
                ("z", false) => Some(shellumi_remote_desktop::RemoteShortcut::CtrlZ),
                ("z", true) => Some(shellumi_remote_desktop::RemoteShortcut::CtrlShiftZ),
                _ => None,
            };
            if let Some(sc) = shortcut {
                // Temporarily release Super if it was already forwarded so remote OS
                // receives a clean Ctrl+* chord without Win+Ctrl+*.
                let release_super = self
                    .rd_input_controllers
                    .get_mut(&tab_id)
                    .and_then(|c| c.on_key_up("platform").ok())
                    .unwrap_or_default();
                if !release_super.is_empty() {
                    self.dispatch_rd_inputs(tab_id, release_super);
                }
                if sc == shellumi_remote_desktop::RemoteShortcut::CtrlV {
                    self.remote_desktop_paste_transaction(tab_id, cx);
                    return;
                }
                if let Some(tab_idx) = self.tabs.iter().position(|t| t.id == tab_id) {
                    self.remote_desktop_send_shortcut(tab_idx, sc, cx);
                }
                return;
            }
            // Non-convenience Cmd+key: flush deferred Super press if not yet transmitted
            let need_super = self
                .rd_input_controllers
                .get(&tab_id)
                .is_some_and(|c| !c.held_keys.contains_key("platform"));
            if need_super {
                let super_key = shellumi_remote_desktop::RemoteKey {
                    keysym: 0xFFEB,
                    scancode: 0x5B,
                    extended: true,
                    is_modifier: true,
                    key_name: "platform".into(),
                };
                if let Some(ctrl) = self.rd_input_controllers.get_mut(&tab_id) {
                    if let Ok(inputs) = ctrl.on_key_down("platform", super_key, false) {
                        self.dispatch_rd_inputs(tab_id, inputs);
                    }
                }
            }
        }

        // Native Ctrl+V paste transaction (respecting ClipboardPolicy)
        if ks.modifiers.control && !ks.modifiers.alt && !ks.modifiers.platform && ks.key == "v" {
            self.remote_desktop_paste_transaction(tab_id, cx);
            return;
        }

        // Separate IME/composed text from physical shortcut keys
        if !ks.modifiers.control && !ks.modifiers.alt && !ks.modifiers.platform {
            if let Some(ch_str) = ks.key_char.as_deref().filter(|s| !s.is_empty()) {
                let is_composed_or_non_ascii = !ch_str.is_ascii() || ch_str != ks.key;
                if is_composed_or_non_ascii
                    && gpui_keystroke_to_remote_key(ks).is_none_or(|rk| rk.scancode == 0)
                {
                    let result = {
                        let Some(ctrl) = self.rd_input_controllers.get_mut(&tab_id) else {
                            return;
                        };
                        ctrl.on_committed_text(ch_str)
                    };
                    if let Ok(inputs) = result {
                        self.dispatch_rd_inputs(tab_id, inputs);
                    }
                    return;
                }
            }
        }

        if let Some(remote_key) = gpui_keystroke_to_remote_key(ks) {
            let result = {
                let Some(ctrl) = self.rd_input_controllers.get_mut(&tab_id) else {
                    return;
                };
                ctrl.on_key_down(ks.key.clone(), remote_key, event.is_held)
            };
            if let Ok(inputs) = result {
                self.dispatch_rd_inputs(tab_id, inputs);
            }
        } else if let Some(ch_str) = ks.key_char.as_deref().filter(|s| !s.is_empty()) {
            let result = {
                let Some(ctrl) = self.rd_input_controllers.get_mut(&tab_id) else {
                    return;
                };
                ctrl.on_committed_text(ch_str)
            };
            if let Ok(inputs) = result {
                self.dispatch_rd_inputs(tab_id, inputs);
            }
        }
    }

    pub(crate) fn remote_desktop_handle_key_up(
        &mut self,
        tab_id: u64,
        event: &gpui::KeyUpEvent,
        _cx: &mut Context<Self>,
    ) {
        let result = {
            let Some(ctrl) = self.rd_input_controllers.get_mut(&tab_id) else {
                return;
            };
            ctrl.on_key_up(&event.keystroke.key)
        };
        if let Ok(inputs) = result {
            self.dispatch_rd_inputs(tab_id, inputs);
        }
    }

    pub(crate) fn remote_desktop_handle_modifiers_changed(
        &mut self,
        tab_id: u64,
        event: &gpui::ModifiersChangedEvent,
        _cx: &mut Context<Self>,
    ) {
        let new_mods = shellumi_remote_desktop::KeyModifiers {
            shift: event.modifiers.shift,
            ctrl: event.modifiers.control,
            alt: event.modifiers.alt,
            meta: event.modifiers.platform,
        };
        let mut inputs = Vec::new();
        if let Some(ctrl) = self.rd_input_controllers.get_mut(&tab_id) {
            if !ctrl.connected || ctrl.view_only {
                return;
            }
            let old = ctrl.modifiers;
            ctrl.modifiers = new_mods;
            let defer_super = self.rd_keyboard_mapping
                == shellumi_remote_desktop::KeyboardMappingMode::MacToWindowsLinux;
            for (was, is, id, keysym, scancode, extended) in [
                (
                    old.shift,
                    new_mods.shift,
                    "shift",
                    0xFFE1u32,
                    0x2Au16,
                    false,
                ),
                (old.ctrl, new_mods.ctrl, "control", 0xFFE3, 0x1D, false),
                (old.alt, new_mods.alt, "alt", 0xFFE9, 0x38, false),
                (old.meta, new_mods.meta, "platform", 0xFFEB, 0x5B, true),
            ] {
                if was != is {
                    // In MacToWindowsLinux mode, defer sending Super down until a non-convenience
                    // key is pressed so Cmd+C/V/X/A/Z never emits Super+Ctrl+V.
                    if id == "platform" && is && defer_super {
                        continue;
                    }
                    let key = shellumi_remote_desktop::RemoteKey {
                        keysym,
                        scancode,
                        extended,
                        is_modifier: true,
                        key_name: id.to_string(),
                    };
                    if is {
                        if let Ok(ev) = ctrl.on_key_down(id, key, false) {
                            inputs.extend(ev);
                        }
                    } else if let Ok(ev) = ctrl.on_key_up(id) {
                        inputs.extend(ev);
                    }
                }
            }
        }
        self.dispatch_rd_inputs(tab_id, inputs);
    }
}

fn gpui_button_to_domain(
    button: gpui::MouseButton,
) -> Option<shellumi_remote_desktop::MouseButton> {
    match button {
        gpui::MouseButton::Left => Some(shellumi_remote_desktop::MouseButton::Left),
        gpui::MouseButton::Middle => Some(shellumi_remote_desktop::MouseButton::Middle),
        gpui::MouseButton::Right => Some(shellumi_remote_desktop::MouseButton::Right),
        gpui::MouseButton::Navigate(gpui::NavigationDirection::Back) => {
            Some(shellumi_remote_desktop::MouseButton::Button4)
        }
        gpui::MouseButton::Navigate(gpui::NavigationDirection::Forward) => {
            Some(shellumi_remote_desktop::MouseButton::Button5)
        }
    }
}

pub(crate) fn gpui_keystroke_to_remote_key(
    ks: &gpui::Keystroke,
) -> Option<shellumi_remote_desktop::RemoteKey> {
    let name = ks.key.as_str();
    let (keysym, scancode, extended, is_modifier) = match name {
        "escape" => (0xFF1B, 0x01, false, false),
        "backspace" => (0xFF08, 0x0E, false, false),
        "tab" => (0xFF09, 0x0F, false, false),
        "enter" | "return" => (0xFF0D, 0x1C, false, false),
        "space" | " " => (0x0020, 0x39, false, false),
        "left" => (0xFF51, 0x4B, true, false),
        "up" => (0xFF52, 0x48, true, false),
        "right" => (0xFF53, 0x4D, true, false),
        "down" => (0xFF54, 0x50, true, false),
        "home" => (0xFF50, 0x47, true, false),
        "end" => (0xFF57, 0x4F, true, false),
        "pageup" => (0xFF55, 0x49, true, false),
        "pagedown" => (0xFF56, 0x51, true, false),
        "insert" => (0xFF63, 0x52, true, false),
        "delete" => (0xFFFF, 0x53, true, false),
        "f1" => (0xFFBE, 0x3B, false, false),
        "f2" => (0xFFBF, 0x3C, false, false),
        "f3" => (0xFFC0, 0x3D, false, false),
        "f4" => (0xFFC1, 0x3E, false, false),
        "f5" => (0xFFC2, 0x3F, false, false),
        "f6" => (0xFFC3, 0x40, false, false),
        "f7" => (0xFFC4, 0x41, false, false),
        "f8" => (0xFFC5, 0x42, false, false),
        "f9" => (0xFFC6, 0x43, false, false),
        "f10" => (0xFFC7, 0x44, false, false),
        "f11" => (0xFFC8, 0x57, false, false),
        "f12" => (0xFFC9, 0x58, false, false),
        "shift" => (0xFFE1, 0x2A, false, true),
        "rshift" | "rightshift" => (0xFFE2, 0x36, false, true),
        "control" | "ctrl" => (0xFFE3, 0x1D, false, true),
        "rcontrol" | "rightcontrol" => (0xFFE4, 0x1D, true, true),
        "alt" => (0xFFE9, 0x38, false, true),
        "ralt" | "rightalt" => (0xFFEA, 0x38, true, true),
        "platform" | "cmd" | "super" | "win" => (0xFFEB, 0x5B, true, true),
        "rplatform" | "rightsuper" => (0xFFEC, 0x5C, true, true),
        "capslock" => (0xFFE5, 0x3A, false, false),
        "numlock" => (0xFF7F, 0x45, false, false),
        "scrolllock" => (0xFF14, 0x46, false, false),
        "printscreen" => (0xFF61, 0x37, true, false),
        "pause" => (0xFF13, 0x45, false, false),
        "kp_0" => (0xFFB0, 0x52, false, false),
        "kp_1" => (0xFFB1, 0x4F, false, false),
        "kp_2" => (0xFFB2, 0x50, false, false),
        "kp_3" => (0xFFB3, 0x51, false, false),
        "kp_4" => (0xFFB4, 0x4B, false, false),
        "kp_5" => (0xFFB5, 0x4C, false, false),
        "kp_6" => (0xFFB6, 0x4D, false, false),
        "kp_7" => (0xFFB7, 0x47, false, false),
        "kp_8" => (0xFFB8, 0x48, false, false),
        "kp_9" => (0xFFB9, 0x49, false, false),
        "kp_decimal" => (0xFFAE, 0x53, false, false),
        "kp_divide" => (0xFFAF, 0x35, true, false),
        "kp_multiply" => (0xFFAA, 0x37, false, false),
        "kp_subtract" => (0xFFAD, 0x4A, false, false),
        "kp_add" => (0xFFAB, 0x4E, false, false),
        "kp_enter" => (0xFF8D, 0x1C, true, false),
        _ => {
            let ch = name.chars().next().filter(|_| name.chars().count() == 1)?;
            let sc = ascii_char_to_scancode(ch);
            let cp = ch as u32;
            let keysym = if (0x0020..=0x007E).contains(&cp) || (0x00A0..=0x00FF).contains(&cp) {
                cp
            } else {
                0x0100_0000 | cp
            };
            if sc != 0 || keysym != 0 {
                (keysym, sc, false, false)
            } else {
                return None;
            }
        }
    };
    Some(shellumi_remote_desktop::RemoteKey {
        keysym,
        scancode,
        extended,
        is_modifier,
        key_name: name.to_string(),
    })
}

fn ascii_char_to_scancode(ch: char) -> u16 {
    match ch.to_ascii_lowercase() {
        '1' | '!' => 0x02,
        '2' | '@' => 0x03,
        '3' | '#' => 0x04,
        '4' | '$' => 0x05,
        '5' | '%' => 0x06,
        '6' | '^' => 0x07,
        '7' | '&' => 0x08,
        '8' | '*' => 0x09,
        '9' | '(' => 0x0A,
        '0' | ')' => 0x0B,
        '-' | '_' => 0x0C,
        '=' | '+' => 0x0D,
        'q' => 0x10,
        'w' => 0x11,
        'e' => 0x12,
        'r' => 0x13,
        't' => 0x14,
        'y' => 0x15,
        'u' => 0x16,
        'i' => 0x17,
        'o' => 0x18,
        'p' => 0x19,
        '[' | '{' => 0x1A,
        ']' | '}' => 0x1B,
        'a' => 0x1E,
        's' => 0x1F,
        'd' => 0x20,
        'f' => 0x21,
        'g' => 0x22,
        'h' => 0x23,
        'j' => 0x24,
        'k' => 0x25,
        'l' => 0x26,
        ';' | ':' => 0x27,
        '\'' | '"' => 0x28,
        '`' | '~' => 0x29,
        '\\' | '|' => 0x2B,
        'z' => 0x2C,
        'x' => 0x2D,
        'c' => 0x2E,
        'v' => 0x2F,
        'b' => 0x30,
        'n' => 0x31,
        'm' => 0x32,
        ',' | '<' => 0x33,
        '.' | '>' => 0x34,
        '/' | '?' => 0x35,
        ' ' => 0x39,
        _ => 0,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn first_frame_deadline_distinguishes_missing_image_and_hidden_canvas() {
        let mut deadline = FirstFrameDeadline::default();
        let seconds = Duration::from_secs;
        assert_eq!(deadline.check(seconds(29), false, false), None);
        assert_eq!(
            deadline.check(seconds(30), false, false),
            Some(FirstFrameFailure::MissingImage)
        );

        let mut deadline = FirstFrameDeadline::default();
        assert_eq!(deadline.check(seconds(1), true, false), None);
        assert_eq!(deadline.check(seconds(90), true, false), None);
        assert_eq!(deadline.check(seconds(100), true, true), None);
        assert_eq!(deadline.check(seconds(129), true, true), None);
        assert_eq!(
            deadline.check(seconds(130), true, true),
            Some(FirstFrameFailure::NotDrawn)
        );
    }

    #[test]
    fn first_frame_deadline_resets_draw_budget_when_hidden_again() {
        let mut deadline = FirstFrameDeadline::default();
        let seconds = Duration::from_secs;
        assert_eq!(deadline.check(seconds(1), true, true), None);
        assert_eq!(deadline.check(seconds(29), true, false), None);
        assert_eq!(deadline.check(seconds(100), true, true), None);
        assert_eq!(deadline.check(seconds(129), true, true), None);
        assert_eq!(
            deadline.check(seconds(130), true, true),
            Some(FirstFrameFailure::NotDrawn)
        );
    }

    #[test]
    fn shared_rdp_worker_rejects_local_override_and_retry_policy() {
        use shellumi_remote_desktop::{ReconnectPolicy, RemoteProtocol, SessionConfig};
        let mut cfg = SessionConfig::new("desktop.test", 3389, RemoteProtocol::Rdp);
        cfg.username = Some("operator".into());
        cfg.enable_audio = false;
        cfg.reconnect_policy = ReconnectPolicy::disabled();
        let target = actual_shared_target(&cfg).unwrap();
        assert_eq!(target.destination.host(), "desktop.test");
        assert_eq!(target.destination.username(), "operator");
        cfg.password = Some("synthetic-local-override".into());
        assert!(actual_shared_target(&cfg).is_err());
        cfg.password = None;
        cfg.tls_strict = false;
        assert!(actual_shared_target(&cfg).is_err());
        cfg.tls_strict = true;
        cfg.reconnect_policy = ReconnectPolicy::default();
        assert!(actual_shared_target(&cfg).is_err());
        cfg.reconnect_policy = ReconnectPolicy::disabled();
        cfg.protocol = RemoteProtocol::Vnc;
        assert!(actual_shared_target(&cfg).is_err());
    }

    #[test]
    fn saved_credential_decision_respects_protocol_and_source() {
        use shellumi_storage::desktop::ResolvedAuthSource::*;
        use RemoteDesktopProtocol::{Rdp, Vnc};

        assert!(saved_credentials_can_connect(
            Rdp,
            SavedIdentity(1),
            Some("operator"),
            Some("  ")
        ));
        assert!(!saved_credentials_can_connect(
            Rdp,
            HostSpecific,
            Some("-"),
            Some("secret")
        ));
        assert!(saved_credentials_can_connect(
            Vnc,
            InheritedGroup(2),
            None,
            Some("secret")
        ));
        assert!(!saved_credentials_can_connect(
            Vnc,
            HostSpecific,
            None,
            None
        ));
        assert!(!saved_credentials_can_connect(
            Vnc,
            AskOnConnect,
            None,
            Some("secret")
        ));
        assert!(saved_credentials_can_connect(
            Vnc,
            NoAuthentication,
            None,
            None
        ));
        assert!(!saved_credentials_can_connect(
            Rdp,
            NoAuthentication,
            None,
            None
        ));
    }

    #[test]
    fn fixed_resize_preset_survives_layout_changes() {
        let mut state = crate::RdAutoResizeState::default();
        state.reset_for_connection(1);
        state.request_resize((1920, 1080), 2, crate::ResizeOrigin::Preset);
        state.invalidate_layout(3);
        let request = state.take_ready_to_dispatch(3, false).unwrap();
        assert_eq!(request.dimensions, (1920, 1080));
        assert_eq!(request.origin, crate::ResizeOrigin::Preset);
        assert!(!state.pending_manual_recalc);
    }

    #[test]
    fn test_compute_legal_rdp_resize_clamps_area_and_aligns_even_width() {
        // Odd width 1281 -> aligned to even 1280
        assert_eq!(
            Shellumi::compute_legal_rdp_resize(1281.7, 720.9, None),
            Some((1280, 720))
        );
        // Area cap exceeded (e.g. 3840x2160 > 2_073_600) -> scales down preserving aspect ratio + even width
        let (w, h) = Shellumi::compute_legal_rdp_resize(3840.0, 2160.0, Some(2_073_600)).unwrap();
        assert!(w * h <= 2_073_600);
        assert_eq!(w % 2, 0);
        // Zero / NaN rejected
        assert_eq!(Shellumi::compute_legal_rdp_resize(0.0, 720.0, None), None);
        assert_eq!(
            Shellumi::compute_legal_rdp_resize(f32::NAN, 720.0, None),
            None
        );
    }

    #[test]
    fn test_rd_resize_coordinator_enforces_single_inflight_coalesces_and_resets() {
        let mut state = crate::RdAutoResizeState::default();
        assert!(matches!(
            state.request_resize((1280, 720), 1, crate::ResizeOrigin::Automatic),
            crate::ResizeRequestOutcome::Debounced { .. }
        ));
        let gen1 = state.debounce_generation;
        assert!(matches!(
            state.request_resize((1440, 900), 1, crate::ResizeOrigin::Automatic),
            crate::ResizeRequestOutcome::Debounced { .. }
        ));
        assert_ne!(state.debounce_generation, gen1);

        // Dispatch (1440, 900) as the single in-flight negotiation.
        let req1 = state
            .take_ready_to_dispatch(1, true)
            .expect("should dispatch 1440x900");
        assert_eq!(req1.dimensions, (1440, 900));
        assert!(state.take_ready_to_dispatch(1, true).is_none());

        // A manual request arriving mid-flight must queue behind in_flight, never dispatch concurrently.
        assert_eq!(
            state.request_resize((1920, 1080), 2, crate::ResizeOrigin::Manual),
            crate::ResizeRequestOutcome::QueuedBehindInFlight
        );
        // An automatic resize must NOT overwrite a queued manual request.
        assert_eq!(
            state.request_resize((1600, 1000), 2, crate::ResizeOrigin::Automatic),
            crate::ResizeRequestOutcome::Skipped
        );

        // Acknowledging (1440, 900) immediately promotes the queued manual (1920, 1080) at epoch 2.
        let req2 = state
            .acknowledge((1440, 900), 2, true)
            .expect("should promote queued manual resize");
        assert_eq!(req2.dimensions, (1920, 1080));
        assert_eq!(req2.origin, crate::ResizeOrigin::Manual);
        assert_ne!(req2.request_id, req1.request_id);

        // Reconnect resets in-flight, desired, confirmed, and bumps generations cleanly.
        state.reset_for_connection(2);
        assert_eq!(state.connection_generation, 2);
        assert_eq!(state.in_flight, None);
        assert_eq!(state.desired, None);
        assert_eq!(state.last_confirmed, None);
    }

    #[test]
    fn test_rd_resize_request_id_prevents_stale_timeouts_and_handles_queue_failure_and_worker_rejection(
    ) {
        let mut state = crate::RdAutoResizeState::default();
        state.request_resize((1280, 720), 1, crate::ResizeOrigin::Automatic);
        let req1 = state.take_ready_to_dispatch(1, true).unwrap();

        // Queue failure clears in_flight immediately without leaving request stuck.
        state.fail_dispatch(req1.request_id, "channel full".into());
        assert_eq!(state.in_flight, None);
        assert_eq!(state.last_error.as_deref(), Some("channel full"));

        // Stale timeout for req1 must NOT cancel req2 even with identical dimensions.
        state.request_resize((1280, 720), 1, crate::ResizeOrigin::Manual);
        let req2 = state.take_ready_to_dispatch(1, true).unwrap();
        assert_ne!(req1.request_id, req2.request_id);
        assert_eq!(state.timeout_request(req1.request_id, 1, true), None);
        assert_eq!(state.in_flight, Some(req2));

        // Worker ResizeFailed clears matching in-flight and records last_rejected.
        assert_eq!(
            state.handle_resize_failed((1280, 720), "worker rejected".into(), 1, true),
            None
        );
        assert_eq!(state.in_flight, None);
        assert_eq!(state.last_rejected, Some((1280, 720)));
        assert_eq!(state.last_error.as_deref(), Some("worker rejected"));

        // Delayed ack for an older size cannot complete a newer in-flight size.
        state.request_resize((1920, 1080), 2, crate::ResizeOrigin::Manual);
        let req3 = state.take_ready_to_dispatch(2, true).unwrap();
        let _ = state.acknowledge((1280, 720), 2, true);
        assert_eq!(state.in_flight, Some(req3));
    }

    #[test]
    fn test_disabling_dynamic_resize_cancels_auto_work_and_prevents_reactivation_on_reenable() {
        let mut state = crate::RdAutoResizeState::default();
        assert_eq!(state.acknowledge((1280, 720), 1, true), None);
        assert_eq!(state.last_confirmed, Some((1280, 720)));

        // Queued automatic request is dropped and auto_cancel_generation increments when disabled.
        let cancel_before = state.auto_cancel_generation;
        state.request_resize((1440, 900), 2, crate::ResizeOrigin::Automatic);
        state.cancel_automatic();
        assert_ne!(state.auto_cancel_generation, cancel_before);
        assert_eq!(state.desired, None);
        assert_eq!(state.last_confirmed, Some((1280, 720)));

        // Disable then RE-ENABLE before an old in-flight automatic timeout executes:
        // the old request's auto_cancel_generation no longer matches, so it must NEVER retry!
        state.request_resize((1600, 1000), 3, crate::ResizeOrigin::Automatic);
        let auto_req = state.take_ready_to_dispatch(3, true).unwrap();
        state.cancel_automatic(); // disabled
                                  // Re-enabled (dynamic_resize_enabled = true again), but old auto_req has stale token:
        assert_eq!(state.timeout_request(auto_req.request_id, 3, true), None);
        assert_eq!(state.in_flight, None);

        // The canceled request may still be executing on the server.
        assert_eq!(
            state.request_resize((1920, 1080), 4, crate::ResizeOrigin::Manual),
            crate::ResizeRequestOutcome::Skipped
        );
        assert_eq!(state.acknowledge((1280, 720), 4, true), None);
        assert!(state.settling_after_timeout);
        assert_eq!(state.acknowledge((1600, 1000), 4, true), None);
        assert!(!state.settling_after_timeout);
        // Pending manual requests are preserved when automatic resizing is canceled.
        state.request_resize((1920, 1080), 4, crate::ResizeOrigin::Manual);
        state.cancel_automatic();
        let manual_req = state
            .take_ready_to_dispatch(4, false)
            .expect("manual request should survive cancel_automatic");
        assert_eq!(manual_req.origin, crate::ResizeOrigin::Manual);
        assert_eq!(manual_req.dimensions, (1920, 1080));
        assert_eq!(state.last_confirmed, Some((1600, 1000)));
    }

    #[test]
    fn timed_out_resize_drops_queued_work_until_transport_reset() {
        let mut state = crate::RdAutoResizeState::default();
        state.request_resize((1256, 811), 1, crate::ResizeOrigin::Automatic);
        let request = state.take_ready_to_dispatch(1, true).unwrap();
        state.request_resize((1920, 1080), 1, crate::ResizeOrigin::Preset);
        assert_eq!(state.timeout_request(request.request_id, 1, true), None);
        assert!(state.settling_after_timeout);
        assert!(state.desired.is_none());
        assert_eq!(
            state.request_resize((1920, 1080), 1, crate::ResizeOrigin::Preset),
            crate::ResizeRequestOutcome::Skipped
        );
        state.reset_for_connection(2);
        assert_eq!(
            state.request_resize((1920, 1080), 1, crate::ResizeOrigin::Preset),
            crate::ResizeRequestOutcome::DispatchNow
        );
    }

    #[test]
    fn test_invalidate_layout_discards_obsolete_geometry_and_flags_manual_recalc() {
        let mut layout_epoch = 1u64;
        let mut measurements = std::collections::HashMap::new();
        let mut states = std::collections::HashMap::new();
        measurements.insert(
            42,
            crate::CanvasMeasurement {
                tab_id: 42,
                layout_epoch,
                viewport: gpui::Bounds::default(),
            },
        );
        let mut st = crate::RdAutoResizeState::default();
        st.request_resize((1280, 720), layout_epoch, crate::ResizeOrigin::Automatic);
        let debounce_before = st.debounce_generation;
        states.insert(42, st);

        // Layout invalidation (e.g. inspector open, sidebar collapse, DPI change)
        Shellumi::invalidate_layout_state_all(&mut layout_epoch, &mut measurements, &mut states);
        assert_eq!(layout_epoch, 2);
        assert!(measurements.is_empty());
        let st_after = states.get(&42).unwrap();
        assert_eq!(st_after.layout_generation, 2);
        assert_ne!(st_after.debounce_generation, debounce_before);
        assert_eq!(st_after.desired, None);

        // Manual request invalidated before dispatch flags pending_manual_recalc instead of sending obsolete dimensions.
        states
            .get_mut(&42)
            .unwrap()
            .request_resize((1440, 900), 2, crate::ResizeOrigin::Manual);
        Shellumi::invalidate_layout_state_all(&mut layout_epoch, &mut measurements, &mut states);
        assert_eq!(layout_epoch, 3);
        let st_manual = states.get_mut(&42).unwrap();
        assert!(st_manual.pending_manual_recalc);
        assert_eq!(st_manual.desired, None);

        // In-flight request from epoch 3 must NOT retry if layout advances to epoch 4 before timeout.
        st_manual.pending_manual_recalc = false;
        st_manual.request_resize((1600, 900), 3, crate::ResizeOrigin::Automatic);
        let in_flight = st_manual.take_ready_to_dispatch(3, true).unwrap();
        Shellumi::invalidate_layout_state_all(&mut layout_epoch, &mut measurements, &mut states);
        assert_eq!(
            states
                .get_mut(&42)
                .unwrap()
                .timeout_request(in_flight.request_id, layout_epoch, true),
            None
        );
    }

    #[test]
    fn test_worker_channel_resize_submission_failure_and_confirmation_lifecycle() {
        let (cmd_tx, cmd_rx) = async_channel::bounded(4);
        let (evt_tx, evt_rx) = async_channel::bounded(4);
        let mut state = crate::RdAutoResizeState::default();

        // 1. Coordinator queues and submits RequestResize over SessionCommand channel.
        state.request_resize((1600, 900), 1, crate::ResizeOrigin::Automatic);
        let req1 = state.take_ready_to_dispatch(1, true).unwrap();
        cmd_tx
            .try_send(shellumi_remote_desktop::SessionCommand::RequestResize {
                identity: shellumi_remote_desktop::SessionIdentity::new(1, 1, 1),
                width: req1.dimensions.0,
                height: req1.dimensions.1,
            })
            .unwrap();
        match cmd_rx.try_recv().unwrap() {
            shellumi_remote_desktop::SessionCommand::RequestResize { width, height, .. } => {
                assert_eq!((width, height), (1600, 900));
            }
            other => panic!("unexpected command: {other:?}"),
        }

        // 2. Worker emits ResizeFailed, while a manual request is queued behind it.
        assert_eq!(
            state.request_resize((1920, 1080), 1, crate::ResizeOrigin::Manual),
            crate::ResizeRequestOutcome::QueuedBehindInFlight
        );
        evt_tx
            .try_send(shellumi_remote_desktop::SessionEvent::ResizeFailed {
                width: 1600,
                height: 900,
                reason: "worker input channel closed".to_string(),
            })
            .unwrap();
        let next = match evt_rx.try_recv().unwrap() {
            shellumi_remote_desktop::SessionEvent::ResizeFailed {
                width,
                height,
                reason,
            } => state.handle_resize_failed((width, height), reason, 1, true),
            _ => panic!("expected ResizeFailed"),
        };
        let req2 = next.expect("queued manual request should promote after ResizeFailed");
        assert_eq!(req2.dimensions, (1920, 1080));
        assert_eq!(req2.origin, crate::ResizeOrigin::Manual);

        // 3. Worker confirms 1920x1080 via RemoteResize.
        evt_tx
            .try_send(shellumi_remote_desktop::SessionEvent::RemoteResize {
                width: 1920,
                height: 1080,
            })
            .unwrap();
        match evt_rx.try_recv().unwrap() {
            shellumi_remote_desktop::SessionEvent::RemoteResize { width, height } => {
                assert_eq!(state.acknowledge((width, height), 1, true), None);
            }
            _ => panic!("expected RemoteResize"),
        }
        assert_eq!(state.in_flight, None);
        assert_eq!(state.last_confirmed, Some((1920, 1080)));
    }
}
