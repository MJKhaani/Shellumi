//! In-workspace tab for one opt-in remote Windows PowerShell command session.
use crate::{
    text_input::TextInput,
    theme::{rgb, MacTheme},
    ui::components::{AppButton, ButtonVariant, PasswordField, TextField},
    SavedHost, SessionKind, SessionTab, SessionTabOrigin, Shellumi,
};
use gpui::{div, prelude::*, px, Context, Entity, Focusable, Render, Window};
use shellumi_core::winrm::{
    session::{WinRmCancellation, WinRmCertificateVerification, WinRmMetrics, WinRmSession},
    WinRmEndpoint, WinRmTransport,
};
use shellumi_ui::components::{
    action_icon::ActionIcon,
    button::ButtonSize,
    notice::{notice_card, NoticeKind},
};
use std::{
    collections::VecDeque,
    time::{Duration, Instant},
};
use zeroize::Zeroizing;

#[derive(Clone)]
struct WinRmVaultCredential {
    database: String,
    vault_id: String,
    host_id: i64,
    destination: shellumi_core::SshDestination,
    transport: WinRmTransport,
    requires_exception: bool,
    key: shellumi_core::VaultKey,
}

impl WinRmVaultCredential {
    fn resolve(self) -> Result<(String, Zeroizing<String>), &'static str> {
        let runtime = tokio::runtime::Builder::new_current_thread()
            .build()
            .map_err(|_| "The saved WinRM password could not be opened.")?;
        runtime.block_on(async move {
            use shellumi_storage::HostStore;
            let unavailable = "The saved WinRM password is no longer available. Reopen this host.";
            let mut store = HostStore::open_with_key(&self.database, Some(&self.key))
                .await
                .map_err(|_| unavailable)?;
            store.set_vault_id(
                shellumi_core::VaultId::new(&self.vault_id).map_err(|_| unavailable)?,
            );
            let host = store
                .get_host(self.host_id)
                .await
                .map_err(|_| unavailable)?
                .ok_or(unavailable)?;
            if host.protocol() != shellumi_core::ConnectionProtocol::WinRm
                || host.destination != self.destination
                || host.auth_dependency_unresolved
            {
                return Err("The saved WinRM host changed. Reopen it before connecting.");
            }
            let options = crate::winrm_host_options::WinRmHostOptions::from_config(
                host.protocol_config.as_deref(),
            );
            if options.transport != self.transport
                || (self.requires_exception
                    && !options.allows_tls_exception(
                        host.destination.host(),
                        host.destination.port().get(),
                    ))
            {
                return Err(
                    "The saved WinRM transport or trust setting changed. Reopen this host.",
                );
            }
            let password = store
                .resolve_vault_host_password(&host, Some(&self.key))
                .await
                .map_err(|_| unavailable)?
                .ok_or(unavailable)?;
            Ok((
                host.destination.username().to_owned(),
                Zeroizing::new(password.expose_secret().to_owned()),
            ))
        })
    }
}

pub(crate) struct WinRmSessionView {
    endpoint: WinRmEndpoint,
    title: String,
    username: Entity<TextInput>,
    password: Entity<TextInput>,
    vault_credential: Option<WinRmVaultCredential>,
    command: Entity<TextInput>,
    session: Option<WinRmSession>,
    cancellation: WinRmCancellation,
    busy: bool,
    connected: bool,
    info: &'static str,
    connection_failed: bool,
    output: String,
    generation: u64,
    // Pending opt-in is consumed when a connect attempt starts, never persisted.
    certificate_verification: WinRmCertificateVerification,
    certificate_verification_skipped: bool,
    monitor_enabled: bool,
    monitor_interval: Duration,
    monitor_generation: u64,
    collecting: bool,
    latest_metric: Option<(Instant, WinRmMetrics)>,
    samples: VecDeque<(WinRmMetrics, Option<(f64, f64)>)>,
    metrics_status: Option<&'static str>,
}

impl Shellumi {
    pub(crate) fn open_winrm_session(
        &mut self,
        host: &SavedHost,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        self.open_winrm_with_certificate_verification(
            host,
            WinRmCertificateVerification::Verify,
            window,
            cx,
        );
    }

    /// The only insecure entry point is an explicit action on this saved host's
    /// Inspector. It neither writes a host setting nor affects any other session.
    pub(crate) fn open_winrm_inspector_exception(
        &mut self,
        selected: &SavedHost,
        vault_id: &str,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        use crate::ui::inspector::coordinator::{InspectorMode, InspectorTarget};
        let inspector_matches = self
            .inspector_coordinator
            .active()
            .is_some_and(|inspector| {
                inspector.mode == InspectorMode::View
                    && inspector.vault_id == vault_id
                    && inspector.target == InspectorTarget::Host(Some(selected.id))
            });
        if self.active_vault_id != vault_id
            || !inspector_matches
            || self.unlock_vault_modal.is_some()
        {
            tracing::debug!("Discarded stale WinRM inspector certificate exception");
            return;
        }
        let current = match &self.hosts {
            crate::HostState::Loaded(hosts) => hosts
                .iter()
                .find(|host| {
                    host.id == selected.id
                        && host.protocol() == shellumi_core::ConnectionProtocol::WinRm
                        && host.destination == selected.destination
                })
                .cloned(),
            _ => None,
        };
        if let Some(host) = current {
            let options = crate::winrm_host_options::WinRmHostOptions::from_config(
                host.protocol_config.as_deref(),
            );
            if !options.allows_tls_exception(host.destination.host(), host.destination.port().get())
            {
                tracing::debug!("Discarded a stale or disabled WinRM TLS exception");
                return;
            }
            self.open_winrm_with_certificate_verification(
                &host,
                WinRmCertificateVerification::SkipOnce,
                window,
                cx,
            );
        }
    }

    fn open_winrm_with_certificate_verification(
        &mut self,
        host: &SavedHost,
        certificate_verification: WinRmCertificateVerification,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        if self.unlock_vault_modal.is_some() {
            return;
        }
        if !cfg!(target_os = "windows") {
            self.desktop.message = Some(
                "WinRM PowerShell sessions are available from the Windows desktop app only.".into(),
            );
            tracing::debug!("WinRM session blocked on unsupported client OS");
            cx.notify();
            return;
        }
        let options = crate::winrm_host_options::WinRmHostOptions::from_config(
            host.protocol_config.as_deref(),
        );
        let Ok(endpoint) = WinRmEndpoint::from_saved_host_with_transport(
            host.destination.host(),
            host.destination.port().get(),
            options.transport,
        ) else {
            self.desktop.message = Some("This saved host has an invalid WinRM endpoint.".into());
            tracing::warn!("Rejected an invalid WinRM endpoint");
            cx.notify();
            return;
        };
        let saved = host
            .protocol_config
            .as_deref()
            .and_then(|config| serde_json::from_str::<crate::HostAuthMetadata>(config).ok())
            .is_some_and(|metadata| metadata.vault_host_password);
        let vault_credential = if saved {
            match (self.active_vault_db_path(), self.active_vault_key()) {
                (Some(database), Some(key)) => Some(WinRmVaultCredential {
                    database,
                    vault_id: self.active_vault_id.clone(),
                    host_id: host.id,
                    destination: host.destination.clone(),
                    transport: options.transport,
                    requires_exception: certificate_verification
                        == WinRmCertificateVerification::SkipOnce,
                    key,
                }),
                _ => {
                    self.desktop.message =
                        Some("Unlock the vault before opening this WinRM host.".into());
                    cx.notify();
                    return;
                }
            }
        } else {
            None
        };
        self.insert_winrm_tab(
            host,
            endpoint,
            vault_credential,
            certificate_verification,
            window,
            cx,
        );
    }

    fn insert_winrm_tab(
        &mut self,
        host: &SavedHost,
        endpoint: WinRmEndpoint,
        vault_credential: Option<WinRmVaultCredential>,
        certificate_verification: WinRmCertificateVerification,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        if !self.prepare_new_session_view(cx) {
            return;
        }
        let title = host.name.clone();
        let initial_user = host.destination.username();
        let has_saved_password = vault_credential.is_some();
        let monitor_interval = Duration::from_secs(u64::from(
            self.desktop
                .preferences
                .terminal_resources_seconds
                .clamp(5, 300),
        ));
        let view = cx.new(|cx| WinRmSessionView {
            endpoint,
            title: title.clone(),
            username: cx.new(|cx| TextInput::new(cx, initial_user, "DOMAIN\\user or user@domain")),
            password: cx.new(|cx| TextInput::new(cx, "", "Windows account password").masked()),
            info: "Enter the Windows account and password.",
            connection_failed: false,
            vault_credential,
            command: cx.new(|cx| TextInput::new(cx, "", "PowerShell command")),
            session: None,
            cancellation: WinRmCancellation::default(),
            busy: false,
            connected: false,
            output: String::new(),
            generation: 0,
            certificate_verification,
            certificate_verification_skipped: false,
            monitor_enabled: false,
            monitor_interval,
            monitor_generation: 0,
            collecting: false,
            latest_metric: None,
            samples: VecDeque::new(),
            metrics_status: None,
        });
        self.next_tab_id = self.next_tab_id.wrapping_add(1);
        self.tabs.push(SessionTab {
            origin: SessionTabOrigin::capture(self.page, self.active_tab_idx),
            id: self.next_tab_id,
            name: title,
            kind: SessionKind::WinRm,
            panes: Vec::new(),
            active_pane_idx: 0,
            split: None,
            layout_tree: None,
            sftp_state: None,
            remote_desktop_state: None,
            multiplayer: None,
            collab_state: None,
            winrm: Some(WinRmTab {
                vault_id: self.active_vault_id.clone(),
                view: view.clone(),
            }),
        });
        self.select_tab(Some(self.tabs.len() - 1), window, cx);
        if has_saved_password {
            view.update(cx, |view, cx| view.connect(cx));
        } else {
            let focus = view.read(cx).password.read(cx).focus_handle(cx);
            window.focus(&focus);
        }
        tracing::debug!("Opened WinRM as a workspace tab");
    }

    pub(crate) fn close_all_winrm_tabs(&mut self, cx: &mut Context<Self>) {
        self.remove_winrm_tabs(None, cx);
    }

    pub(crate) fn close_winrm_tabs(&mut self, vault_id: &str, cx: &mut Context<Self>) {
        self.remove_winrm_tabs(Some(vault_id), cx);
    }

    fn remove_winrm_tabs(&mut self, vault_id: Option<&str>, cx: &mut Context<Self>) {
        for pos in (0..self.tabs.len()).rev() {
            if self.tabs[pos]
                .winrm
                .as_ref()
                .is_some_and(|tab| vault_id.is_none_or(|vault_id| tab.vault_id == vault_id))
            {
                self.remove_session_tab(pos, cx);
            }
        }
    }
}

pub(crate) struct WinRmTab {
    vault_id: String,
    pub(crate) view: Entity<WinRmSessionView>,
}

impl WinRmTab {
    pub(crate) fn close(self, cx: &mut gpui::App) {
        self.view.update(cx, |view, cx| {
            view.disconnect(cx);
            view.vault_credential = None;
        });
    }
}

impl WinRmSessionView {
    fn begin_certificate_verification(&mut self) -> WinRmCertificateVerification {
        let verification = std::mem::take(&mut self.certificate_verification);
        self.certificate_verification_skipped =
            verification == WinRmCertificateVerification::SkipOnce;
        verification
    }

    fn connect(&mut self, cx: &mut Context<Self>) {
        if self.busy || self.connected {
            return;
        }
        let username = self.username.read(cx).value().trim().to_owned();
        let password = Zeroizing::new(self.password.read(cx).value().to_owned());
        self.password.update(cx, |field, cx| field.clear_secret(cx));
        let vault_credential = self.vault_credential.clone();
        if vault_credential.is_none() && (username.is_empty() || password.is_empty()) {
            self.info = "Enter the Windows account and password.";
            self.connection_failed = true;
            cx.notify();
            return;
        }
        self.cancellation = WinRmCancellation::default();
        let cancellation = self.cancellation.clone();
        let endpoint = self.endpoint.clone();
        let generation = self.generation;
        let certificate_verification = self.begin_certificate_verification();
        self.busy = true;
        self.connection_failed = false;
        self.info = if self.certificate_verification_skipped {
            tracing::warn!("Using a user-approved, one-attempt WinRM certificate exception");
            "Connecting over HTTPS without verifying the server identity…"
        } else if endpoint.transport() == WinRmTransport::Http {
            "Connecting over HTTP with WinRM message encryption…"
        } else {
            "Connecting over verified HTTPS…"
        };
        tracing::debug!(transport = ?endpoint.transport(), "Starting user-requested WinRM session");
        let task = cx.background_executor().spawn(async move {
            let (username, password) = match vault_credential {
                Some(credential) => credential.resolve()?,
                None => (username, password),
            };
            WinRmSession::connect(
                endpoint,
                username,
                password,
                certificate_verification,
                cancellation,
            )
        });
        cx.spawn(async move |view, cx| {
            let result = task.await;
            let _ = view.update(cx, |this, cx| {
                if this.generation != generation {
                    return;
                }
                this.busy = false;
                match result {
                    Ok(session) => {
                        this.session = Some(session);
                        this.connected = true;
                        this.info = "Connected · Remote Windows PowerShell";
                    }
                    Err(message) => {
                        this.certificate_verification_skipped = false;
                        tracing::warn!(reason = message, "Could not establish the WinRM session");
                        this.connection_failed = true;
                        this.info = message;
                    }
                }
                cx.notify();
            });
        })
        .detach();
        cx.notify();
    }

    fn send(&mut self, cx: &mut Context<Self>) {
        if self.busy || !self.connected {
            return;
        }
        let command = self.command.read(cx).value().trim().to_owned();
        if command.is_empty() || command.len() > 8_192 || command.contains(['\n', '\r', '\0']) {
            self.info = "Enter one nonempty PowerShell command (up to 8 KiB).";
            cx.notify();
            return;
        }
        let Some(mut session) = self.session.take() else {
            return;
        };
        self.command.update(cx, |field, cx| field.clear_secret(cx));
        self.busy = true;
        self.info = "Running command on the remote host…";
        let generation = self.generation;
        let task = cx.background_executor().spawn(async move {
            let result = session.invoke(&command);
            (session, result)
        });
        cx.spawn(async move |view, cx| {
            let (session, result) = task.await;
            let _ = view.update(cx, |this, cx| {
                if this.generation != generation {
                    return;
                }
                this.busy = false;
                match result {
                    Ok(output) => {
                        this.output = output;
                        this.session = Some(session);
                        this.info = "Connected · Remote Windows PowerShell";
                    }
                    Err(message) => {
                        tracing::warn!("The WinRM session closed during command execution");
                        this.connected = false;
                        this.certificate_verification_skipped = false;
                        this.info = message;
                    }
                }
                cx.notify();
            });
        })
        .detach();
        cx.notify();
    }

    fn toggle_monitoring(&mut self, cx: &mut Context<Self>) {
        if !self.connected {
            return;
        }
        self.monitor_generation = self.monitor_generation.wrapping_add(1);
        self.monitor_enabled = !self.monitor_enabled;
        self.latest_metric = None;
        self.samples.clear();
        self.metrics_status = None;
        if self.monitor_enabled {
            tracing::debug!("User enabled optional Windows resource monitoring");
            self.poll_metrics(self.monitor_generation, cx);
        }
        cx.notify();
    }

    fn poll_metrics(&mut self, generation: u64, cx: &mut Context<Self>) {
        if !self.monitor_enabled || generation != self.monitor_generation || !self.connected {
            return;
        }
        if self.busy || self.collecting || self.session.is_none() {
            self.schedule_metrics(generation, cx);
            return;
        }
        let Some(mut session) = self.session.take() else {
            return;
        };
        let session_generation = self.generation;
        self.collecting = true;
        let task = cx.background_executor().spawn(async move {
            let result = session.sample_resources();
            (session, result)
        });
        cx.spawn(async move |view, cx| {
            let (session, result) = task.await;
            let _ = view.update(cx, |view, cx| {
                if view.generation != session_generation {
                    return;
                }
                view.collecting = false;
                match result {
                    Ok(sample) => {
                        view.session = Some(session);
                        if view.monitor_enabled && generation == view.monitor_generation {
                            if let Some(metrics) = sample {
                                let now = Instant::now();
                                let network = view.latest_metric.and_then(|(previous, value)| {
                                    metrics.network_rates(
                                        value,
                                        now.saturating_duration_since(previous),
                                    )
                                });
                                if view.samples.len() >= 32 {
                                    view.samples.pop_front();
                                }
                                view.samples.push_back((metrics, network));
                                view.latest_metric = Some((now, metrics));
                                view.metrics_status = None;
                            } else {
                                view.latest_metric = None;
                                view.metrics_status =
                                    Some("Windows resource counters are unavailable.");
                            }
                            view.schedule_metrics(generation, cx);
                        }
                    }
                    Err(message) => {
                        view.connected = false;
                        view.certificate_verification_skipped = false;
                        view.monitor_enabled = false;
                        view.latest_metric = None;
                        view.samples.clear();
                        view.metrics_status = None;
                        view.info = message;
                        tracing::warn!("WinRM session stopped during resource collection");
                    }
                }
                cx.notify();
            });
        })
        .detach();
        cx.notify();
    }

    fn schedule_metrics(&self, generation: u64, cx: &mut Context<Self>) {
        let delay = self.monitor_interval;
        cx.spawn(async move |view, cx| {
            cx.background_executor().timer(delay).await;
            let _ = view.update(cx, |view, cx| view.poll_metrics(generation, cx));
        })
        .detach();
    }

    fn disconnect(&mut self, cx: &mut Context<Self>) {
        self.generation = self.generation.wrapping_add(1);
        if self.session.take().is_none() {
            self.cancellation.cancel();
        }
        self.output.clear();
        self.monitor_generation = self.monitor_generation.wrapping_add(1);
        self.monitor_enabled = false;
        self.collecting = false;
        self.latest_metric = None;
        self.samples.clear();
        self.metrics_status = None;
        self.password.update(cx, |field, cx| field.clear_secret(cx));
        self.command.update(cx, |field, cx| field.clear_secret(cx));
        self.connected = false;
        self.busy = false;
        self.certificate_verification = WinRmCertificateVerification::Verify;
        self.certificate_verification_skipped = false;
        self.connection_failed = false;
        self.info = "Disconnected.";
        tracing::debug!("WinRM session disconnected");
        cx.notify();
    }
}

impl Drop for WinRmSessionView {
    fn drop(&mut self) {
        if self.session.take().is_none() {
            self.cancellation.cancel();
        }
    }
}

impl Render for WinRmSessionView {
    fn render(&mut self, _: &mut Window, cx: &mut Context<Self>) -> impl IntoElement {
        let pending_exception =
            self.certificate_verification == WinRmCertificateVerification::SkipOnce;
        let connected = self.connected;
        let connecting = self.busy && !connected;
        let toolbar = div()
            .flex()
            .flex_wrap()
            .items_center()
            .gap_2()
            .px_3()
            .py_2()
            .border_b_1()
            .border_color(rgb(MacTheme::SEPARATOR))
            .child(div().text_sm().child(format!("{} · WinRM", self.title)))
            .when(connected, |toolbar| {
                toolbar
                    .child(
                        div()
                            .text_xs()
                            .text_color(rgb(MacTheme::TEXT_SECONDARY))
                            .child(self.info),
                    )
                    .child(div().flex_1())
                    .child(
                        AppButton::with_icon(
                            "winrm-monitor-toggle",
                            if self.monitor_enabled {
                                "Stop monitoring"
                            } else {
                                "Monitor resources (Experimental)"
                            },
                            ButtonVariant::Ghost,
                            ActionIcon::Terminal,
                        )
                        .on_click(cx.listener(|view, _, _, cx| view.toggle_monitoring(cx))),
                    )
                    .child(
                        AppButton::with_icon(
                            "winrm-disconnect",
                            "Disconnect",
                            ButtonVariant::Ghost,
                            ActionIcon::Stop,
                        )
                        .on_click(cx.listener(|view, _, _, cx| view.disconnect(cx))),
                    )
            });
        let body = if connected {
            div()
                .id("winrm-console")
                .flex_1()
                .min_h_0()
                .flex()
                .flex_col()
                .when(self.certificate_verification_skipped, |view| {
                    view.child(notice_card(
                        NoticeKind::Warning,
                        None,
                        "The WinRM server identity was not verified for this connection.",
                    ))
                })
                .when(self.monitor_enabled, |view| {
                    view.child(crate::terminal_resources::winrm_resources_bar(
                        &self.samples,
                        self.metrics_status,
                    ))
                })
                .child(
                    div()
                        .id("winrm-output")
                        .flex_1()
                        .min_h_0()
                        .overflow_y_scroll()
                        .p_3()
                        .font_family(crate::MONOSPACE_FONT)
                        .text_sm()
                        .child(self.output.clone()),
                )
                .child(
                    div()
                        .id("winrm-command-row")
                        .flex()
                        .items_center()
                        .gap_2()
                        .p_2()
                        .border_t_1()
                        .border_color(rgb(MacTheme::SEPARATOR))
                        .on_key_down(cx.listener(|view, event: &gpui::KeyDownEvent, _, cx| {
                            if event.keystroke.key == "enter" {
                                cx.stop_propagation();
                                view.send(cx);
                            }
                        }))
                        .child(div().flex_1().min_w_0().child(self.command.clone()))
                        .child(if self.collecting || self.busy {
                            AppButton::disabled("Busy", ButtonSize::Sm).into_any_element()
                        } else {
                            AppButton::with_icon(
                                "winrm-run",
                                "Run",
                                ButtonVariant::Primary,
                                ActionIcon::Play,
                            )
                            .on_click(cx.listener(|view, _, _, cx| view.send(cx)))
                            .into_any_element()
                        }),
                )
        } else {
            let status = if self.connection_failed {
                NoticeKind::Error
            } else {
                NoticeKind::Info
            };
            div().id("winrm-connect-scroll").flex_1().min_h_0().overflow_y_scroll()
                .flex().items_center().justify_center().p_4()
                .child(div().w_full().max_w(px(460.)).flex().flex_col().gap_3().p_4()
                    .rounded_lg().border_1().border_color(rgb(MacTheme::SEPARATOR))
                    .bg(rgb(MacTheme::SURFACE))
                    .child(notice_card(status, None, self.info))
                    .when(pending_exception || (connecting && self.certificate_verification_skipped), |card| {
                        card.child(notice_card(NoticeKind::Warning, None,
                            "This attempt will not verify the WinRM server identity. HTTPS is still required."))
                    })
                    .when(!connecting && self.vault_credential.is_none(), |card| {
                        card.child(TextField::new("Windows account", self.username.clone()))
                            .child(PasswordField::new("Password (not saved)", self.password.clone()))
                    })
                    .child(div().flex().justify_end().child(if connecting {
                        AppButton::with_icon("winrm-cancel", "Cancel", ButtonVariant::Secondary, ActionIcon::Close)
                            .on_click(cx.listener(|view, _, _, cx| view.disconnect(cx)))
                    } else {
                        AppButton::with_icon(
                            "winrm-connect",
                            if pending_exception { "Connect without verification" }
                            else if self.connection_failed && self.endpoint.transport() == WinRmTransport::Https { "Retry with TLS verification" }
                            else if self.connection_failed { "Retry" }
                            else { "Connect" },
                            ButtonVariant::Primary, ActionIcon::Play,
                        ).on_click(cx.listener(|view, _, _, cx| view.connect(cx)))
                    })))
        };
        div()
            .size_full()
            .flex()
            .flex_col()
            .bg(rgb(MacTheme::CONTENT_BG))
            .text_color(rgb(MacTheme::TEXT_PRIMARY))
            .child(toolbar)
            .child(body)
    }
}

/// Exercise tab wiring with a reserved test endpoint, without opening a network session.
#[cfg(feature = "monitoring-acceptance")]
#[doc(hidden)]
pub fn verify_winrm_tab_lifecycle(cx: &mut gpui::App) {
    let handle = cx
        .open_window(gpui::WindowOptions::default(), |window, cx| {
            cx.new(|cx| Shellumi::new(None, window, cx))
        })
        .unwrap();
    let host = SavedHost {
        id: 1,
        name: "WinRM Fixture".into(),
        destination: shellumi_core::SshDestination::new("winrm.example.invalid", "fixture", 5986)
            .expect("fixture destination"),
        group_name: None,
        tags: Vec::new(),
        jump_host: None,
        startup_snippet_id: None,
        protocol: "winrm".into(),
        protocol_config: None,
        identity_id: None,
        auth_dependency_unresolved: false,
        unresolved_identity_name: None,
    };
    let window_count = cx.windows().len();
    let (first_id, view) = handle
        .update(cx, |app, window, cx| {
            app.page = Some("Overview");
            app.hosts = crate::HostState::Loaded(Vec::new());
            let open = |app: &mut Shellumi, window: &mut Window, cx: &mut Context<Shellumi>| {
                if cfg!(target_os = "windows") {
                    app.connect(&host, window, cx);
                } else {
                    // The UI is portable; the authenticated transport is Windows-only.
                    let endpoint = WinRmEndpoint::from_saved_host(
                        host.destination.host(),
                        host.destination.port().get(),
                    )
                    .unwrap();
                    app.insert_winrm_tab(
                        &host,
                        endpoint,
                        None,
                        WinRmCertificateVerification::Verify,
                        window,
                        cx,
                    );
                }
            };
            app.insert_winrm_tab(
                &host,
                WinRmEndpoint::from_saved_host(host.destination.host(), 5986).unwrap(),
                None,
                WinRmCertificateVerification::SkipOnce,
                window,
                cx,
            );
            let first = &app.tabs[0];
            assert_eq!(first.kind, SessionKind::WinRm);
            assert!(first.panes.is_empty());
            assert_eq!(app.active_tab_idx, Some(0));
            let id = first.id;
            let view = first.winrm.as_ref().unwrap().view.clone();
            view.update(cx, |view, _| {
                assert_eq!(
                    view.certificate_verification,
                    WinRmCertificateVerification::SkipOnce,
                    "the Inspector launch policy is copied into only the new tab"
                );
                assert_eq!(
                    view.begin_certificate_verification(),
                    WinRmCertificateVerification::SkipOnce
                );
                assert!(view.certificate_verification_skipped);
                assert_eq!(
                    view.begin_certificate_verification(),
                    WinRmCertificateVerification::Verify,
                    "a second attempt must verify without another opt-in"
                );
                view.certificate_verification = WinRmCertificateVerification::SkipOnce;
            });
            open(app, window, cx);
            assert_eq!(app.tabs.len(), 2);
            assert_eq!(app.active_tab_idx, Some(1));
            let second = app.tabs[1].winrm.as_ref().unwrap().view.read(cx);
            assert!(!second.connected);
            assert_eq!(
                second.certificate_verification,
                WinRmCertificateVerification::Verify,
                "one tab’s opt-in must not affect another tab"
            );
            app.select_tab(Some(0), window, cx);
            assert_eq!(app.active_tab_idx, Some(0));
            (id, view)
        })
        .unwrap();
    assert_eq!(
        cx.windows().len(),
        window_count,
        "WinRM must not open a separate window"
    );
    cx.update_window(handle.into(), |_, window, cx| window.draw(cx).clear())
        .unwrap();
    handle
        .update(cx, |app, window, cx| {
            view.read(cx).password.clone().update(cx, |field, cx| {
                field.set_value("fixture-only", cx);
            });
            app.close_tab(first_id, window, cx);
            assert_eq!(app.page, Some("Overview"));
            assert_eq!(app.active_tab_idx, None);
            assert_eq!(app.tabs.len(), 1);
            assert!(view.read(cx).password.read(cx).value().is_empty());
            assert_eq!(
                view.read(cx).certificate_verification,
                WinRmCertificateVerification::Verify
            );
            assert!(!view.read(cx).certificate_verification_skipped);
            app.close_winrm_tabs("another-vault", cx);
            assert_eq!(app.tabs.len(), 1);
            let vault_id = app.active_vault_id.clone();
            app.close_winrm_tabs(&vault_id, cx);
            assert!(app.tabs.is_empty());
            assert_eq!(app.page, Some("Overview"));
            window.remove_window();
        })
        .unwrap();
}
