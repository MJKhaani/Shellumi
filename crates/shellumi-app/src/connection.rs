use super::*;
impl crate::ConnectionOpRegistry {
    pub(crate) fn bump_host_revision(&mut self, host_id: i64) {
        let entry = self.host_revisions.entry(host_id).or_insert(0);
        *entry = entry.wrapping_add(1);
    }

    #[allow(clippy::too_many_arguments)]
    pub(crate) fn register(
        &mut self,
        window_id: gpui::WindowId,
        vault_id: String,
        vault_load_generation: u64,
        host_id: i64,
        tab_id: Option<u64>,
        connection_generation: Option<u64>,
        credential_edit_generation: u64,
    ) -> crate::ConnectionOperationContext {
        self.register_scoped(
            window_id,
            vault_id,
            vault_load_generation,
            host_id,
            tab_id,
            connection_generation,
            credential_edit_generation,
            None,
        )
    }

    #[allow(clippy::too_many_arguments)]
    fn register_scoped(
        &mut self,
        window_id: gpui::WindowId,
        vault_id: String,
        vault_load_generation: u64,
        host_id: i64,
        tab_id: Option<u64>,
        connection_generation: Option<u64>,
        credential_edit_generation: u64,
        tunnel_id: Option<i64>,
    ) -> crate::ConnectionOperationContext {
        for rec in self.ops.values_mut() {
            if rec.state == crate::ConnectionOperationState::Pending
                && rec.ctx.vault_id == vault_id
                && rec.ctx.tunnel_id == tunnel_id
                && ((tab_id.is_some() && rec.ctx.tab_id == tab_id)
                    || (tab_id.is_none() && rec.ctx.tab_id.is_none() && rec.ctx.host_id == host_id))
            {
                rec.state = crate::ConnectionOperationState::Superseded;
            }
        }
        self.revoke_ssh_password_handoffs(|ctx| {
            ctx.vault_id == vault_id
                && ctx.tunnel_id == tunnel_id
                && ((tab_id.is_some() && ctx.tab_id == tab_id)
                    || (tab_id.is_none() && ctx.tab_id.is_none() && ctx.host_id == host_id))
        });
        let op_id = self.next_op_id;
        self.next_op_id = self.next_op_id.wrapping_add(1);
        let host_revision = self.host_revisions.get(&host_id).copied().unwrap_or(0);
        let ctx = crate::ConnectionOperationContext {
            window_id,
            vault_id,
            vault_load_generation,
            host_id,
            host_revision,
            operation_id: op_id,
            tunnel_id,
            tab_id,
            connection_generation,
            credential_edit_generation,
        };
        self.ops.insert(
            op_id,
            crate::ConnectionOperationRecord {
                ctx: ctx.clone(),
                state: crate::ConnectionOperationState::Pending,
            },
        );
        if self.ops.len() > 256 {
            self.ops
                .retain(|_, v| v.state == crate::ConnectionOperationState::Pending);
        }
        ctx
    }

    pub(crate) fn track_ssh_password_handoff(
        &mut self,
        scope: &crate::ConnectionOperationContext,
        handoff: shellumi_core::ssh_password_handoff::SshPasswordHandoffRevoker,
    ) -> Result<(), String> {
        self.ssh_password_handoffs
            .retain(|(_, handoff)| handoff.is_active());
        if self.ssh_password_handoffs.len() >= 64 {
            handoff.revoke();
            return Err("Too many SSH password prompts are pending.".into());
        }
        self.ssh_password_handoffs.push((scope.clone(), handoff));
        Ok(())
    }

    pub(crate) fn revoke_ssh_passwords_in_vault(&mut self, vault: &str) {
        self.revoke_ssh_password_handoffs(|ctx| ctx.vault_id == vault);
    }

    fn revoke_ssh_password_handoffs(
        &mut self,
        mut matches: impl FnMut(&crate::ConnectionOperationContext) -> bool,
    ) {
        self.ssh_password_handoffs.retain(|(ctx, handoff)| {
            if matches(ctx) {
                handoff.revoke();
                false
            } else {
                handoff.is_active()
            }
        });
    }

    pub(crate) fn cancel_for_vault(&mut self) {
        self.revoke_ssh_password_handoffs(|_| true);
        for rec in self.ops.values_mut() {
            if rec.state == crate::ConnectionOperationState::Pending {
                rec.state = crate::ConnectionOperationState::Canceled;
            }
        }
    }

    pub(crate) fn cancel_tunnel(&mut self, vault: &str, id: i64) {
        for record in self.ops.values_mut() {
            if record.ctx.vault_id == vault
                && record.ctx.tunnel_id == Some(id)
                && record.state == crate::ConnectionOperationState::Pending
            {
                record.state = crate::ConnectionOperationState::Canceled;
            }
        }
    }

    pub(crate) fn cancel_for_tab(&mut self, tab_id: u64) {
        self.revoke_ssh_password_handoffs(|ctx| ctx.tab_id == Some(tab_id));
        for rec in self.ops.values_mut() {
            if rec.state == crate::ConnectionOperationState::Pending
                && rec.ctx.tab_id == Some(tab_id)
            {
                rec.state = crate::ConnectionOperationState::Canceled;
            }
        }
    }

    pub(crate) fn cancel_for_host(&mut self, host_id: i64) {
        self.revoke_ssh_password_handoffs(|ctx| ctx.host_id == host_id);
        for rec in self.ops.values_mut() {
            if rec.state == crate::ConnectionOperationState::Pending && rec.ctx.host_id == host_id {
                rec.state = crate::ConnectionOperationState::Canceled;
            }
        }
    }

    #[allow(dead_code)]
    pub(crate) fn cancel_for_window(&mut self, window_id: gpui::WindowId) {
        self.revoke_ssh_password_handoffs(|ctx| ctx.window_id == window_id);
        for rec in self.ops.values_mut() {
            if rec.state == crate::ConnectionOperationState::Pending
                && rec.ctx.window_id == window_id
            {
                rec.state = crate::ConnectionOperationState::Canceled;
            }
        }
    }

    #[allow(clippy::too_many_arguments)]
    pub(crate) fn authorize_and_consume(
        &mut self,
        ctx: &crate::ConnectionOperationContext,
        current_window: Option<gpui::WindowId>,
        active_vault_id: &str,
        vault_load_generation: u64,
        vault_locked: bool,
        host_exists: bool,
        tab_state: Option<(bool, Option<u64>, u64)>,
    ) -> Result<(), crate::ConnectionOperationError> {
        self.authorize(
            ctx,
            current_window,
            active_vault_id,
            vault_load_generation,
            vault_locked,
            host_exists,
            tab_state,
        )?;
        if let Some(rec) = self.ops.get_mut(&ctx.operation_id) {
            rec.state = crate::ConnectionOperationState::Consumed;
        }
        Ok(())
    }

    #[allow(clippy::too_many_arguments)]
    fn authorize(
        &self,
        ctx: &crate::ConnectionOperationContext,
        current_window: Option<gpui::WindowId>,
        active_vault_id: &str,
        vault_load_generation: u64,
        vault_locked: bool,
        host_exists: bool,
        tab_state: Option<(bool, Option<u64>, u64)>,
    ) -> Result<(), crate::ConnectionOperationError> {
        let Some(rec) = self.ops.get(&ctx.operation_id) else {
            return Err(crate::ConnectionOperationError(
                "connection operation not registered",
            ));
        };
        match rec.state {
            crate::ConnectionOperationState::Pending => {}
            crate::ConnectionOperationState::Consumed => {
                return Err(crate::ConnectionOperationError(
                    "connection operation already consumed",
                ));
            }
            crate::ConnectionOperationState::Canceled => {
                return Err(crate::ConnectionOperationError(
                    "connection operation was canceled",
                ));
            }
            crate::ConnectionOperationState::Superseded => {
                return Err(crate::ConnectionOperationError(
                    "connection operation was superseded by a newer request",
                ));
            }
        }
        if current_window.is_some_and(|w| w != ctx.window_id) {
            return Err(crate::ConnectionOperationError(
                "originating window closed or changed",
            ));
        }
        if active_vault_id != ctx.vault_id {
            return Err(crate::ConnectionOperationError("active vault changed"));
        }
        if vault_load_generation != ctx.vault_load_generation {
            return Err(crate::ConnectionOperationError("vault reloaded or locked"));
        }
        if vault_locked {
            return Err(crate::ConnectionOperationError("vault is locked"));
        }
        if !host_exists {
            return Err(crate::ConnectionOperationError(
                "host no longer exists in active vault",
            ));
        }
        let current_host_rev = self.host_revisions.get(&ctx.host_id).copied().unwrap_or(0);
        if current_host_rev != ctx.host_revision {
            return Err(crate::ConnectionOperationError(
                "host configuration changed while credential resolution was pending",
            ));
        }
        if ctx.tab_id.is_some() {
            let Some((tab_exists, rd_conn_gen, rd_cred_edit_gen)) = tab_state else {
                return Err(crate::ConnectionOperationError("session tab closed"));
            };
            if !tab_exists {
                return Err(crate::ConnectionOperationError("session tab closed"));
            }
            if let Some(expected_gen) = ctx.connection_generation {
                if rd_conn_gen != Some(expected_gen) {
                    return Err(crate::ConnectionOperationError(
                        "session reconnected or disconnected",
                    ));
                }
            }
            if rd_cred_edit_gen != ctx.credential_edit_generation {
                return Err(crate::ConnectionOperationError(
                    "credentials edited manually while resolution was pending",
                ));
            }
        }
        Ok(())
    }
}

impl Shellumi {
    pub(crate) fn register_connection_op(
        &mut self,
        host_id: i64,
        window: &Window,
        tab_id: Option<u64>,
        connection_generation: Option<u64>,
        credential_edit_generation: u64,
    ) -> crate::ConnectionOperationContext {
        self.connection_ops.register(
            window.window_handle().window_id(),
            self.active_vault_id.clone(),
            self.vault_load_generation,
            host_id,
            tab_id,
            connection_generation,
            credential_edit_generation,
        )
    }

    pub(crate) fn authorize_and_consume_connection_op(
        &mut self,
        ctx: &crate::ConnectionOperationContext,
        current_window: Option<gpui::WindowId>,
    ) -> Result<(), crate::ConnectionOperationError> {
        let host_exists = match &self.hosts {
            HostState::Loaded(hosts) => hosts.iter().any(|h| h.id == ctx.host_id),
            _ => false,
        };
        let tab_state = ctx.tab_id.map(|tid| {
            let tab = self.tabs.iter().find(|t| t.id == tid);
            let tab_exists = tab.is_some();
            let rd_conn_gen = tab
                .and_then(|t| t.remote_desktop_state.as_ref())
                .map(|rd| rd.connection_generation);
            let edit_gen = self.rd_credential_edit_gen.get(&tid).copied().unwrap_or(0);
            (tab_exists, rd_conn_gen, edit_gen)
        });
        self.connection_ops.authorize_and_consume(
            ctx,
            current_window,
            &self.active_vault_id,
            self.vault_load_generation,
            self.unlock_vault_modal.is_some(),
            host_exists,
            tab_state,
        )
    }

    fn check_saved_ssh_prompt_is_current(
        &self,
        ctx: &crate::ConnectionOperationContext,
        window: &Window,
    ) -> bool {
        let host_exists = match &self.hosts {
            HostState::Loaded(hosts) => hosts.iter().any(|host| host.id == ctx.host_id),
            _ => false,
        };
        let tab_state = ctx.tab_id.map(|id| {
            (
                self.tabs.iter().any(|tab| tab.id == id),
                None,
                self.rd_credential_edit_gen.get(&id).copied().unwrap_or(0),
            )
        });
        self.connection_ops
            .authorize(
                ctx,
                Some(window.window_handle().window_id()),
                &self.active_vault_id,
                self.vault_load_generation,
                self.unlock_vault_modal.is_some(),
                host_exists,
                tab_state,
            )
            .is_ok()
    }

    pub(crate) fn launch_ssh_v1(
        &mut self,
        host: &SavedHost,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        if !self.desktop.preferences.allow_ssh_v1
            || host.protocol() != ConnectionProtocol::Ssh
            || self.unlock_vault_modal.is_some()
        {
            return;
        }
        if host
            .jump_host
            .as_ref()
            .is_some_and(|jump| !jump.trim().is_empty())
        {
            self.desktop.message = Some("SSHv1 does not support configured jump hosts.".into());
            cx.notify();
            return;
        }
        let destination = match SshDestination::new(
            host.destination.host(),
            host.destination.username(),
            host.destination.port().get(),
        ) {
            Ok(destination) => destination,
            Err(error) => {
                self.desktop.message = Some(error.to_string());
                cx.notify();
                return;
            }
        };
        let program = if cfg!(target_os = "windows") {
            "plink.exe"
        } else {
            "plink"
        };
        if !std::process::Command::new(program)
            .arg("-V")
            .output()
            .is_ok_and(|output| output.status.success())
        {
            self.desktop.message = Some(
                "SSHv1 requires PuTTY Plink installed on PATH. No connection was started.".into(),
            );
            cx.notify();
            return;
        }
        let arguments = shellumi_core::connection::ssh_v1_plink_arguments(&destination);
        self.start_session(
            format!("{} (SSHv1)", host.name),
            SessionKind::Ssh,
            TerminalCommand::new(program).args(arguments),
            window,
            cx,
        );
    }

    pub(super) fn launch_saved_connection(
        &mut self,
        host: &SavedHost,
        sftp: bool,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        self.launch_saved_connection_target(host, sftp, None, window, cx);
    }

    pub(crate) fn launch_saved_connection_target(
        &mut self,
        host: &SavedHost,
        sftp: bool,
        split: Option<TerminalSplitRequest>,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        if sftp && split.is_some() {
            return;
        }
        let Some(path) = self.active_vault_db_path() else {
            return;
        };
        let allow_imported_key = !sftp && split.is_none() && host.is_ssh();
        let tab_id = split.as_ref().map(|request| request.tab_id);
        let op_ctx = self.register_connection_op(host.id, window, tab_id, None, 0);
        let host = host.clone();
        let host_id = host.id;
        let active_vault_id = op_ctx.vault_id.clone();
        let active_key = self.active_vault_key();
        let handle = window.window_handle();
        let legacy = !sftp && self.desktop.preferences.allow_legacy_ssh_algorithms;
        self.desktop.message = Some("Resolving connection identity…".into());
        cx.notify();
        let task = cx.background_executor().spawn(async move {
            let runtime = tokio::runtime::Builder::new_current_thread()
                .build()
                .map_err(|e| e.to_string())?;
            use shellumi_storage::desktop::{self as storage, SavedSshLaunch};
            let (plan, custody) = if allow_imported_key {
                match runtime.block_on(storage::resolve_interactive_saved_ssh(
                    &path,
                    host_id,
                    &active_vault_id,
                    active_key.as_ref(),
                ))? {
                    SavedSshLaunch::Standard(plan) => (*plan, None),
                    SavedSshLaunch::Imported(imported) => {
                        let mut custody = None;
                        let mut plan = imported.prepare(|bytes| {
                            let (file, passphrase) =
                                crate::imported_ssh_file::ImportedKeyFile::stage(bytes)?;
                            let path = file.ssh_path()?;
                            custody = Some((file, passphrase));
                            Ok(path)
                        })?;
                        isolate_imported_ssh_identity(&mut plan);
                        (plan, custody)
                    }
                }
            } else {
                let plan = runtime.block_on(storage::resolve_connection_with_key(
                    &path,
                    host_id,
                    Some(&active_vault_id),
                    active_key.as_ref(),
                ))?;
                (plan, None)
            };
            let precheck = precheck_saved_ssh_plan(plan, legacy, !sftp)?;
            Ok::<_, String>((precheck, custody))
        });
        cx.spawn(async move |app, cx| {
            let result = match task.await {
                Ok((precheck, custody)) => {
                    approve_saved_ssh_plan(precheck, &handle, &app, &op_ctx, cx)
                        .await.map(|plan| (plan, custody))
                }
                Err(error) => Err(error),
            };
            let result = match result {
                Ok((plan, custody)) => {
                    cx.background_executor()
                        .spawn(async move {
                            let socket = (!sftp && custody.is_none())
                                .then(|| crate::terminal_resources::MonitorSocket::prepare(&plan))
                                .flatten();
                            Ok((plan, socket, custody))
                        })
                        .await
                }
                Err(error) => Err(error),
            };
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
                            "Discarded stale SSH/SFTP connection resolution"
                        );
                        return;
                    }
                    let result = result.and_then(|(plan, socket, custody)| {
                        let program = if sftp { "sftp" } else { "ssh" };
                        let mut arguments = if sftp {
                            plan.sftp_arguments.clone()
                        } else {
                            plan.ssh_arguments.clone()
                        };
                        if let Some(socket) = &socket {
                            socket.foreground_args(&mut arguments);
                        }
                        let (custody, staging_passphrase) = match custody {
                            Some((file, passphrase)) => (Some(file), passphrase),
                            None => (None, None),
                        };
                        let command = if let Some(passphrase) = staging_passphrase {
                            let (command, handoff) = askpass::imported_key_credentials(&plan, passphrase)?
                                .attach(TerminalCommand::new(program).args(arguments));
                            if let Some(handoff) = handoff {
                                app.connection_ops.track_ssh_password_handoff(&op_ctx, handoff)?;
                            }
                            command
                        } else if custody.is_some() {
                            // Keep an original user passphrase in OpenSSH's non-echo prompt.
                            TerminalCommand::new(program).args(arguments).env("SSH_ASKPASS_REQUIRE", "never")
                        } else if plan.uses_vault_password() {
                            let (command, handoff) = askpass::process_credentials(&plan)?
                                .attach(TerminalCommand::new(program).args(arguments));
                            if let Some(handoff) = handoff {
                                app.connection_ops.track_ssh_password_handoff(&op_ctx, handoff)?;
                            }
                            command
                        } else {
                            askpass::command(program, arguments, &plan)?
                        };
                        Ok((command, plan, socket, custody))
                    });
                    match result {
                        Err(error) => {
                            tracing::debug!("Saved SSH or SFTP connection stopped before launch");
                            if !sftp && error != CANCELED && error != KEY_CHANGED {
                                tracing::warn!("Showing a saved SSH connection error before login");
                                std::mem::drop(ssh_safety_prompt(
                                    window,
                                    gpui::PromptLevel::Critical,
                                    "SSH connection could not start",
                                    Some(&error),
                                    &[gpui::PromptButton::Ok("Close".into())],
                                    cx,
                                ));
                            }
                            app.desktop.message =
                                Some(format!("Connection could not start: {error}"));
                            cx.notify();
                        }
                        Ok((command, plan, socket, custody)) => {
                            app.desktop.message = None;
                            let helper_environment = if sftp && !plan.uses_vault_password() {
                                command.env.iter().map(|(key, value)| (key.clone(), value.clone())).collect()
                            } else {
                                Vec::new()
                            };
                            let startup = if sftp || custody.is_some() {
                                None
                            } else {
                                host.startup_snippet_id.map(|id| {
                                    app.snippets
                                        .iter()
                                        .find(|snippet| snippet.id == id)
                                        .map(|snippet| snippet.name.clone())
                                        .unwrap_or_else(|| format!("#{id}"))
                                })
                            };
                            if let Some(request) = split {
                                let tab_id = request.tab_id;
                                let previous_pane_count = app
                                    .tabs
                                    .iter()
                                    .find(|tab| tab.id == tab_id)
                                    .map(|tab| tab.panes.len());
                                app.complete_terminal_split(
                                    request,
                                    Some(host.id),
                                    host.name.clone(),
                                    SessionKind::Ssh,
                                    command,
                                    startup,
                                    window,
                                    cx,
                                );
                                if let Some(pane_id) = app
                                    .tabs
                                    .iter()
                                    .find(|tab| tab.id == tab_id)
                                    .filter(|tab| {
                                        previous_pane_count
                                            .is_some_and(|count| tab.panes.len() > count)
                                    })
                                    .and_then(|tab| tab.panes.last())
                                    .map(|pane| pane.id)
                                {
                                    app.register_terminal_resource_plan(pane_id, &plan, &host, socket);
                                }
                                return;
                            }
                            let previous_tab_count = app.tabs.len();
                            app.start_saved_terminal_session_with_startup(
                                host.id,
                                host.name.clone(),
                                if sftp {
                                    SessionKind::Sftp
                                } else {
                                    SessionKind::Ssh
                                },
                                command,
                                startup,
                                window,
                                cx,
                            );
                            if !sftp && app.tabs.len() > previous_tab_count {
                                if let Some(custody) = custody {
                                    if let Some(pane) = app.tabs.last_mut().and_then(|tab| tab.panes.first_mut()) {
                                        if pane.session.is_some() {
                                            pane.imported_ssh_key = Some(custody);
                                            pane.message = Some("Protected SSH session. Enter the key’s passphrase in the OpenSSH prompt. Recording and collaboration are off.".into());
                                        }
                                    }
                                    return;
                                }
                                if let Some(pane_id) = app
                                    .tabs
                                    .last()
                                    .and_then(|tab| tab.panes.first())
                                    .map(|pane| pane.id)
                                {
                                    app.register_terminal_resource_plan(pane_id, &plan, &host, socket);
                                }
                            }
                            if sftp && app.tabs.len() > previous_tab_count {
                                let vault_options = if plan.uses_vault_password() {
                                    let gate = app.sftp_controller.auth_gate.clone();
                                    let scope = app.current_vault_scope();
                                    match crate::saved_sftp_options(plan.clone(), &SftpConnectOptions::default(), move || gate.is_authorized(&scope)) {
                                        Ok(options) => Some(options),
                                        Err(error) => {
                                            tracing::warn!("Could not prepare the saved SFTP credential provider");
                                            app.desktop.message = Some(error.to_string());
                                            cx.notify();
                                            return;
                                        }
                                    }
                                } else {
                                    None
                                };
                                if let Some(browser) =
                                    app.tabs.last_mut().and_then(|tab| tab.sftp_state.as_mut())
                                {
                                    browser.destination = Some(plan.destination.clone());
                                    browser.jump_host = plan.jump_host.clone();
                                    browser.connection_options = vault_options.unwrap_or_else(|| SftpConnectOptions {
                                        port: Some(plan.destination.port().get()),
                                        identity_file: plan.identity_file.clone(),
                                        certificate_file: plan.certificate_file.clone(),
                                        extra_ssh_options: plan.authentication_options.clone(),
                                        environment: helper_environment,
                                        ..Default::default()
                                    });
                                    // Stored secrets use a separate askpass process and require existing host trust.
                                    browser.mode = SftpTabMode::DualPane;
                                }
                                let index = app.tabs.len().saturating_sub(1);
                                app.sftp_refresh_remote(index, cx);
                            }
                        }
                    }
                });
            });
        })
        .detach();
    }
}

/// No external config, forwarded agents, other identities or multiplexed
/// transports may inherit the encrypted session key or its local passphrase.
pub(crate) fn isolate_imported_ssh_identity(plan: &mut shellumi_core::connection::ConnectionPlan) {
    for argument in &mut plan.ssh_arguments {
        if argument == "StrictHostKeyChecking=ask" {
            *argument = "StrictHostKeyChecking=yes".into();
        }
    }
    let mut scoped = vec!["-F".to_owned(), "none".to_owned()];
    for option in [
        "IdentityAgent=none",
        "AddKeysToAgent=no",
        "ControlPath=none",
        "ForwardAgent=no",
        "PasswordAuthentication=no",
        "KbdInteractiveAuthentication=no",
        "HostbasedAuthentication=no",
        "GSSAPIAuthentication=no",
        "BatchMode=no",
        "PermitLocalCommand=no",
        "UpdateHostKeys=no",
        "NoHostAuthenticationForLocalhost=no",
        "ClearAllForwardings=yes",
    ] {
        scoped.extend(["-o".to_owned(), option.to_owned()]);
    }
    plan.ssh_arguments.splice(0..0, scoped);
}

pub(crate) type SavedSshPrecheck = (
    shellumi_core::connection::ConnectionPlan,
    ssh_trust::HostTrust,
    Option<Vec<(String, String)>>,
);

pub(crate) fn precheck_saved_ssh_plan(
    plan: shellumi_core::connection::ConnectionPlan,
    legacy: bool,
    verify: bool,
) -> Result<SavedSshPrecheck, String> {
    precheck_saved_ssh_plan_with(
        plan,
        legacy,
        verify,
        shellumi_core::connection::supported_legacy_ssh_options,
        |plan| ssh_trust::check(plan, None),
    )
}

pub(crate) type LegacySshOptions = Vec<(String, String)>;

pub(crate) fn precheck_workspace_ssh_plan(
    plan: shellumi_core::connection::ConnectionPlan,
    legacy: bool,
    supported: &std::sync::OnceLock<LegacySshOptions>,
) -> Result<SavedSshPrecheck, String> {
    precheck_saved_ssh_plan_with(
        plan,
        legacy,
        true,
        || {
            supported
                .get_or_init(shellumi_core::connection::supported_legacy_ssh_options)
                .clone()
        },
        |plan| ssh_trust::check(plan, None),
    )
}

fn precheck_saved_ssh_plan_with(
    mut plan: shellumi_core::connection::ConnectionPlan,
    legacy: bool,
    verify: bool,
    supported_options: impl Fn() -> Vec<(String, String)>,
    check: impl FnOnce(
        &shellumi_core::connection::ConnectionPlan,
    ) -> Result<ssh_trust::HostTrust, String>,
) -> Result<SavedSshPrecheck, String> {
    if legacy {
        let options = supported_options();
        shellumi_core::connection::append_legacy_ssh_options(&mut plan.ssh_arguments, &options);
    }
    let trust = if !verify {
        ssh_trust::HostTrust::ConfiguredRoute
    } else {
        check(&plan)?
    };
    let compatible = if let ssh_trust::HostTrust::LegacyRequired(ref offer) = trust {
        if legacy {
            None
        } else {
            let options = supported_options();
            offer.overlaps(&options).then_some(options)
        }
    } else {
        None
    };
    Ok((plan, trust, compatible))
}

pub(crate) const CANCELED: &str = "SSH connection canceled.";
const KEY_CHANGED: &str = "SSH connection blocked because the server’s host key changed.";
const INCOMPATIBLE: &str = "This server did not negotiate a supported SSH algorithm. Check the server’s configuration or update its SSH software.";

pub(crate) async fn approve_saved_ssh_plan(
    precheck: SavedSshPrecheck,
    handle: &gpui::AnyWindowHandle,
    app: &gpui::WeakEntity<Shellumi>,
    op_ctx: &crate::ConnectionOperationContext,
    cx: &mut gpui::AsyncApp,
) -> Result<shellumi_core::connection::ConnectionPlan, String> {
    let (mut plan, mut trust, compatible) = precheck;
    if matches!(trust, ssh_trust::HostTrust::LegacyRequired(_)) {
        let Some(options) = compatible else {
            return Err(INCOMPATIBLE.into());
        };
        let answer = handle.update(cx, |_, window, cx| {
            app.update(cx, |app, cx| {
                app.check_saved_ssh_prompt_is_current(op_ctx, window).then(|| ssh_safety_prompt(window,
                    gpui::PromptLevel::Warning,
                    "Try legacy SSH algorithms?",
                    Some("This server offers an older SSH algorithm your client supports. Try legacy compatibility for this connection only? Host-key verification remains required. Update the server to use modern algorithms when possible."),
                    &[gpui::PromptButton::Cancel("Cancel".into()),
                      gpui::PromptButton::Other("Try once".into())],
                    cx,
                ))
            }).ok().flatten()
        }).ok().flatten();
        let Some(answer) = answer else {
            return Err(CANCELED.into());
        };
        if answer.await != Some(1) || !saved_ssh_prompt_current(handle, app, op_ctx, cx) {
            return Err(CANCELED.into());
        }
        tracing::info!("User approved legacy SSH algorithms for one connection");
        let retried = cx
            .background_executor()
            .spawn(async move {
                shellumi_core::connection::append_legacy_ssh_options(
                    &mut plan.ssh_arguments,
                    &options,
                );
                let trust = ssh_trust::check(&plan, None)?;
                Ok::<_, String>((plan, trust))
            })
            .await?;
        (plan, trust) = retried;
        if trust == ssh_trust::HostTrust::ConfiguredRoute {
            return Err("The SSH route changed. Reconnect before using legacy algorithms.".into());
        }
    }
    match trust {
        ssh_trust::HostTrust::Ready => Ok(require_verified_ssh_host(plan)),
        ssh_trust::HostTrust::ConfiguredRoute => Ok(plan),
        ssh_trust::HostTrust::LegacyRequired(_) => Err(INCOMPATIBLE.into()),
        ssh_trust::HostTrust::Unknown {
            endpoint,
            fingerprint,
        } => {
            let detail = format!(
                "{endpoint}\n\nServer fingerprint: {fingerprint}\n\nVerify it from the server console or another trusted source. Saving the key allows Shellumi to connect. Cancel leaves it unsaved."
            );
            let response = handle
                .update(cx, |_, window, cx| {
                    app.update(cx, |app, cx| {
                        app.check_saved_ssh_prompt_is_current(op_ctx, window)
                            .then(|| {
                                ssh_safety_prompt(
                                    window,
                                    gpui::PromptLevel::Warning,
                                    "SSH server key isn’t saved",
                                    Some(&detail),
                                    &[
                                        gpui::PromptButton::Cancel("Cancel".into()),
                                        gpui::PromptButton::Other("Save key and connect".into()),
                                    ],
                                    cx,
                                )
                            })
                    })
                    .ok()
                    .flatten()
                })
                .ok()
                .flatten();
            let Some(response) = response else {
                return Err(CANCELED.into());
            };
            if response.await != Some(1) {
                return Err(CANCELED.into());
            }
            if !saved_ssh_prompt_current(handle, app, op_ctx, cx) {
                return Err(CANCELED.into());
            }
            let approved = cx
                .background_executor()
                .spawn(async move {
                    let state = ssh_trust::check(&plan, Some((&endpoint, &fingerprint)))?;
                    Ok::<_, String>((plan, state))
                })
                .await?;
            match approved {
                (plan, ssh_trust::HostTrust::Ready) => Ok(require_verified_ssh_host(plan)),
                (
                    _,
                    ssh_trust::HostTrust::Changed {
                        presented, saved, ..
                    },
                ) => {
                    std::mem::drop(changed_ssh_key_prompt(
                        handle, app, op_ctx, presented, saved, false, cx,
                    ));
                    Err(KEY_CHANGED.into())
                }
                (_, ssh_trust::HostTrust::Unknown { .. }) => {
                    tracing::warn!("The SSH host fingerprint did not match the approved challenge");
                    Err("The SSH server offered a different fingerprint. Reconnect and verify it before trusting it.".into())
                }
                _ => Err("OpenSSH could not verify the approved key. No login was started.".into()),
            }
        }
        ssh_trust::HostTrust::Changed {
            presented,
            saved,
            replacement,
        } => {
            let answer = changed_ssh_key_prompt(
                handle,
                app,
                op_ctx,
                presented,
                saved,
                replacement.is_some(),
                cx,
            );
            let Some(replacement) = replacement else {
                return Err(KEY_CHANGED.into());
            };
            let Some(answer) = answer else {
                return Err(CANCELED.into());
            };
            if answer.await != Some(1) || !saved_ssh_prompt_current(handle, app, op_ctx, cx) {
                return Err(CANCELED.into());
            }
            cx.background_executor()
                .spawn(async move {
                    ssh_trust::replace_verified_key(&plan, &replacement)?;
                    Ok(require_verified_ssh_host(plan))
                })
                .await
        }
    }
}

fn ssh_safety_prompt(
    window: &mut Window,
    level: gpui::PromptLevel,
    message: &str,
    detail: Option<&str>,
    responses: &[gpui::PromptButton],
    cx: &mut gpui::App,
) -> impl std::future::Future<Output = Option<usize>> {
    // The Windows native task-dialog backend can fail to create a dialog
    // without falling back. This prompt uses our shared in-app safety dialog.
    cx.set_prompt_builder(shellumi_ui::components::safety_alert::safety_prompt_renderer);
    let response = window.prompt(level, message, detail, responses, cx);
    cx.reset_prompt_builder();
    async move { response.await.ok() }
}

pub(crate) fn saved_ssh_prompt_current(
    handle: &gpui::AnyWindowHandle,
    app: &gpui::WeakEntity<Shellumi>,
    op: &crate::ConnectionOperationContext,
    cx: &mut gpui::AsyncApp,
) -> bool {
    handle
        .update(cx, |_, window, cx| {
            app.update(cx, |app, _| {
                app.check_saved_ssh_prompt_is_current(op, window)
            })
            .unwrap_or(false)
        })
        .unwrap_or(false)
}

fn require_verified_ssh_host(
    mut plan: shellumi_core::connection::ConnectionPlan,
) -> shellumi_core::connection::ConnectionPlan {
    shellumi_core::connection::append_legacy_ssh_options(
        &mut plan.ssh_arguments,
        &[
            ("StrictHostKeyChecking".into(), "yes".into()),
            ("NoHostAuthenticationForLocalhost".into(), "no".into()),
        ],
    );
    plan
}

fn changed_ssh_key_prompt(
    handle: &gpui::AnyWindowHandle,
    app: &gpui::WeakEntity<Shellumi>,
    op: &crate::ConnectionOperationContext,
    presented: Option<String>,
    saved: Vec<String>,
    can_replace: bool,
    cx: &mut gpui::AsyncApp,
) -> Option<impl std::future::Future<Output = Option<usize>> + use<>> {
    let presented = presented.as_deref().unwrap_or("Unavailable");
    let saved = if saved.is_empty() {
        "Unavailable from the default known_hosts file".to_owned()
    } else {
        saved.join(", ")
    };
    let instruction = if can_replace {
        "This could be a key rotation or a different server. Verify the new fingerprint from the server console or another trusted source before replacing the saved key."
    } else {
        "This could be a key rotation or a different server. Verify the new fingerprint independently. Shellumi can’t safely replace this known-host entry; review it in OpenSSH."
    };
    let detail = format!(
        "Saved fingerprint(s): {saved}\nNew fingerprint: {presented}\n\nNo credentials were sent. {instruction}"
    );
    let buttons = if can_replace {
        vec![
            gpui::PromptButton::Cancel("Cancel".into()),
            gpui::PromptButton::Other("Replace verified key and connect".into()),
        ]
    } else {
        vec![gpui::PromptButton::Ok("Close".into())]
    };
    match handle.update(cx, |_, window, cx| {
        if app
            .update(cx, |app, _| {
                app.check_saved_ssh_prompt_is_current(op, window)
            })
            .unwrap_or(false)
        {
            Some(ssh_safety_prompt(
                window,
                gpui::PromptLevel::Critical,
                "SSH server key doesn’t match",
                Some(&detail),
                &buttons,
                cx,
            ))
        } else {
            None
        }
    }) {
        Ok(prompt) => prompt,
        Err(_) => {
            tracing::debug!("Could not show SSH key mismatch because the owning window closed");
            None
        }
    }
}

impl Shellumi {
    pub(super) fn launch_saved_tunnel(
        &mut self,
        host: SavedHost,
        tunnel: SavedTunnel,
        token: uuid::Uuid,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        use shellumi_core::tunnel_runtime::{Update, Worker};
        let vault = self.active_vault_id.clone();
        let id = tunnel.id;
        let Some(database) = self.active_vault_db_path() else {
            self.tunnel_runtime
                .start_failed(&vault, id, token, "The active vault is unavailable.");
            return;
        };
        let op_ctx = self.connection_ops.register_scoped(
            window.window_handle().window_id(),
            vault.clone(),
            self.vault_load_generation,
            host.id,
            None,
            None,
            0,
            Some(id),
        );
        let active_vault_id = vault.clone();
        let active_key = self.active_vault_key();
        let handle = window.window_handle();
        let legacy = self.desktop.preferences.allow_legacy_ssh_algorithms;
        let task = cx.background_executor().spawn(async move {
            let runtime = tokio::runtime::Builder::new_current_thread()
                .build()
                .map_err(|e| e.to_string())?;
            let plan = runtime.block_on(shellumi_storage::desktop::resolve_connection_with_key(
                &database,
                host.id,
                Some(&active_vault_id),
                active_key.as_ref(),
            ))?;
            precheck_saved_ssh_plan(plan, legacy, true)
        });
        cx.spawn(async move |app, cx| {
            let result = match task.await {
                Ok(precheck) => {
                    if !app.update(cx, |app, _| app.tunnel_runtime.is_starting(&vault, id, token)).unwrap_or(false) {
                        return;
                    }
                    approve_saved_ssh_plan(precheck, &handle, &app, &op_ctx, cx).await
                }
                Err(error) => Err(error),
            };
            let _ = handle.update(cx, |_, window, cx| {
                let _ = app.update(cx, |app, cx| {
                    if !app.tunnel_runtime.is_starting(&vault, id, token) {
                        return;
                    }
                    let result = app.authorize_and_consume_connection_op(
                        &op_ctx, Some(window.window_handle().window_id()),
                    ).map_err(|_| "Tunnel startup was canceled because the gateway or vault changed.".to_string())
                     .and(result).and_then(|plan| {
                        if !app.tunnels.iter().any(|current| current.id == id
                            && current.host_id == tunnel.host_id && current.rule == tunnel.rule) {
                            return Err("The tunnel profile changed before startup.".into());
                        }
                        let credentials = askpass::process_credentials(&plan)?;
                        let (worker, pipe) = Worker::spawn(&plan.ssh_arguments, &tunnel.rule, credentials.environment())
                            .map_err(|error| {
                                tracing::warn!(kind = ?error.kind(), "Could not start tunnel worker");
                                "Could not start the background SSH worker.".to_string()
                            })?;
                        let (sender, receiver) = async_channel::unbounded::<Update>();
                        app.tunnel_runtime.attach(&vault, id, token, pipe);
                        std::thread::spawn(move || {
                            worker.run(|update| { let _ = sender.send_blocking(update); });
                            drop(credentials);
                        });
                        Ok(receiver)
                     });
                    match result {
                        Ok(receiver) => {
                            cx.spawn(async move |app, cx| {
                                while let Ok(update) = receiver.recv().await {
                                    let _ = app.update(cx, |app, cx| {
                                        app.tunnel_runtime.update(&vault, id, token, update);
                                        if matches!(update, Update::Exited { .. }) {
                                            app.advance_tunnel_cleanup(&vault, id, cx);
                                        }
                                        cx.notify();
                                    });
                                }
                            }).detach();
                        }
                        Err(error) => {
                            app.tunnel_runtime.start_failed(&vault, id, token, "Tunnel could not start. Check the SSH gateway, credential type, and host key.");
                            if error != CANCELED && error != KEY_CHANGED {
                                app.desktop.message = Some(format!("Tunnel could not start: {error}"));
                            }
                        }
                    }
                    cx.notify();
                });
            });
        })
        .detach();
    }
}

#[cfg(test)]
mod tests {
    #[test]
    fn imported_ssh_plan_requires_strict_trust_and_disables_other_credential_sources() {
        let marker = shellumi_core::Identity {
            id: 1,
            name: "fixture".into(),
            username: "operator".into(),
            auth_method: shellumi_core::AuthMethod::PublicKey {
                key_name: "encrypted fixture".into(),
            },
            password_secret_ref: None,
            key_path: Some("protected staging/identity".into()),
            passphrase_secret_ref: None,
            certificate_path: None,
            tags: vec![],
            comment: None,
            created_at: None,
            updated_at: None,
        };
        let mut plan = shellumi_core::connection::ConnectionPlan::new(
            shellumi_core::SshDestination::new("example.test", "operator", 22).unwrap(),
            Some(&marker),
            None,
        )
        .unwrap();
        super::isolate_imported_ssh_identity(&mut plan);
        assert!(plan
            .ssh_arguments
            .starts_with(&["-F".into(), "none".into()]));
        for option in [
            "StrictHostKeyChecking=yes",
            "IdentityAgent=none",
            "IdentitiesOnly=yes",
            "ControlPath=none",
            "ClearAllForwardings=yes",
            "ForwardAgent=no",
            "PasswordAuthentication=no",
            "KbdInteractiveAuthentication=no",
        ] {
            assert!(plan.ssh_arguments.iter().any(|arg| arg == option));
        }
        assert!(!plan
            .ssh_arguments
            .iter()
            .any(|arg| arg == "StrictHostKeyChecking=ask"));
        assert!(!plan.uses_askpass());
    }

    #[test]
    fn saved_ssh_policy_applies_legacy_setting_before_trust_without_relaxing_host_checks() {
        let plan = shellumi_core::connection::ConnectionPlan::new(
            shellumi_core::SshDestination::new("example.test", "operator", 22).unwrap(),
            None,
            None,
        )
        .unwrap();
        let kex = "KexAlgorithms=+diffie-hellman-group14-sha1";
        for legacy in [false, true] {
            let (prepared, trust, compatible) = super::precheck_saved_ssh_plan_with(
                plan.clone(),
                legacy,
                true,
                || {
                    assert!(legacy, "Do not offer weaker algorithms before negotiation");
                    vec![(
                        "KexAlgorithms".into(),
                        "+diffie-hellman-group14-sha1".into(),
                    )]
                },
                |candidate| {
                    assert_eq!(candidate.ssh_arguments.iter().any(|arg| arg == kex), legacy);
                    assert!(!candidate
                        .ssh_arguments
                        .iter()
                        .any(|arg| arg == "StrictHostKeyChecking=no"));
                    Ok(super::ssh_trust::HostTrust::Ready)
                },
            )
            .unwrap();
            assert!(matches!(trust, super::ssh_trust::HostTrust::Ready));
            assert!(compatible.is_none());
            assert!(super::require_verified_ssh_host(prepared)
                .ssh_arguments
                .iter()
                .any(|arg| arg == "StrictHostKeyChecking=yes"));
        }
    }

    #[test]
    fn verified_saved_ssh_keeps_strict_host_checking_without_touching_sftp() {
        let plan = shellumi_core::connection::ConnectionPlan::new(
            shellumi_core::SshDestination::new("router.test", "admin", 22).unwrap(),
            None,
            None,
        )
        .unwrap();
        let sftp = plan.sftp_arguments.clone();
        let verified = super::require_verified_ssh_host(plan);
        assert!(verified
            .ssh_arguments
            .iter()
            .any(|arg| arg == "StrictHostKeyChecking=yes"));
        assert!(!verified
            .ssh_arguments
            .iter()
            .any(|arg| arg == "StrictHostKeyChecking=ask"));
        assert!(verified
            .ssh_arguments
            .iter()
            .any(|arg| arg == "NoHostAuthenticationForLocalhost=no"));
        assert_eq!(verified.sftp_arguments, sftp);
    }

    use crate::{ConnectionOpRegistry, ConnectionOperationState};

    #[test]
    fn foreground_vault_password_handoff_is_revoked_on_vault_lock() {
        use shellumi_core::{connection::ConnectionPlan, SecretString, SshDestination};
        let plan = ConnectionPlan::new_vault_password(
            SshDestination::new("device.invalid", "operator", 22).unwrap(),
            None,
            SecretString::new("synthetic-helper-fixture".into()),
        )
        .unwrap();
        let (command, revoker) =
            crate::askpass::authorized_foreground_ssh(plan.ssh_arguments.clone(), &plan).unwrap();
        let revoker = revoker.unwrap();
        assert!(revoker.is_active());
        assert!(!command
            .env
            .values()
            .any(|value| value.contains("synthetic-helper-fixture")));
        assert!(!command
            .args
            .iter()
            .any(|value| value.contains("synthetic-helper-fixture")));
        let mut registry = ConnectionOpRegistry::default();
        let scope = registry.register(
            gpui::WindowId::from(1),
            "vault-a".into(),
            1,
            1,
            None,
            None,
            0,
        );
        registry
            .track_ssh_password_handoff(&scope, revoker.clone())
            .unwrap();
        registry.revoke_ssh_passwords_in_vault("vault-b");
        assert!(revoker.is_active());
        registry.revoke_ssh_passwords_in_vault("vault-a");
        assert!(!revoker.is_active());
    }

    #[test]
    fn test_connection_op_supersession_and_independent_rd_sessions() {
        let mut reg = ConnectionOpRegistry {
            next_op_id: 1,
            ..Default::default()
        };
        let w1 = gpui::WindowId::from(1);
        let op_a = reg.register(w1, "vault-a".into(), 1, 1, None, None, 0);
        let op_b = reg.register(w1, "vault-a".into(), 1, 1, None, None, 0);
        assert_eq!(
            reg.ops.get(&op_a.operation_id).unwrap().state,
            ConnectionOperationState::Superseded
        );
        assert!(reg
            .authorize_and_consume(&op_a, Some(w1), "vault-a", 1, false, true, None)
            .is_err());
        assert!(reg
            .authorize_and_consume(&op_b, Some(w1), "vault-a", 1, false, true, None)
            .is_ok());

        let rd1 = reg.register(w1, "vault-a".into(), 1, 1, Some(10), Some(0), 0);
        let rd2 = reg.register(w1, "vault-a".into(), 1, 1, Some(11), Some(0), 0);
        assert!(reg
            .authorize_and_consume(
                &rd2,
                Some(w1),
                "vault-a",
                1,
                false,
                true,
                Some((true, Some(0), 0))
            )
            .is_ok());
        assert!(reg
            .authorize_and_consume(
                &rd1,
                Some(w1),
                "vault-a",
                1,
                false,
                true,
                Some((true, Some(0), 0))
            )
            .is_ok());
    }

    #[test]
    fn test_connection_op_rejects_vault_switch_lock_host_edit_reconnect_manual_edit_and_window_close(
    ) {
        let mut reg = ConnectionOpRegistry {
            next_op_id: 1,
            ..Default::default()
        };
        let w1 = gpui::WindowId::from(1);
        let w2 = gpui::WindowId::from(2);

        let op = reg.register(w1, "vault-a".into(), 1, 1, Some(20), Some(0), 0);
        assert!(reg
            .authorize_and_consume(
                &op,
                Some(w1),
                "vault-b",
                1,
                false,
                true,
                Some((true, Some(0), 0))
            )
            .is_err());
        assert!(reg
            .authorize_and_consume(
                &op,
                Some(w1),
                "vault-a",
                1,
                true,
                true,
                Some((true, Some(0), 0))
            )
            .is_err());
        reg.bump_host_revision(1);
        assert!(reg
            .authorize_and_consume(
                &op,
                Some(w1),
                "vault-a",
                1,
                false,
                true,
                Some((true, Some(0), 0))
            )
            .is_err());

        let op2 = reg.register(w1, "vault-a".into(), 2, 1, Some(20), Some(0), 0);
        assert!(reg
            .authorize_and_consume(
                &op2,
                Some(w1),
                "vault-a",
                2,
                false,
                true,
                Some((true, Some(1), 0))
            )
            .is_err());
        assert!(reg
            .authorize_and_consume(
                &op2,
                Some(w1),
                "vault-a",
                2,
                false,
                true,
                Some((true, Some(0), 1))
            )
            .is_err());
        assert!(reg
            .authorize_and_consume(
                &op2,
                Some(w2),
                "vault-a",
                2,
                false,
                true,
                Some((true, Some(0), 0))
            )
            .is_err());

        reg.cancel_for_window(w1);
        assert!(reg
            .authorize_and_consume(
                &op2,
                Some(w1),
                "vault-a",
                2,
                false,
                true,
                Some((true, Some(0), 0))
            )
            .is_err());
    }
}
