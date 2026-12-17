#![allow(dead_code)]
//! Host inspector rendering and actions for View, Edit, and Create modes.

use crate::theme::{
    accent_blue, caption, danger, rgb, subheader, surface, text_primary, text_secondary, MacTheme,
};
use crate::ui::components::button::{AppButton, ButtonVariant};
use crate::ui::components::form::{
    combo_box, combo_box_option, combo_box_trigger, disclosure_header, inline_notice,
    required_field, simple_field, simple_section,
};
use crate::ui::components::inspector_shell::InspectorShell;
use crate::ui::inspector::coordinator::{InspectorMode, InspectorTarget};
use crate::ui::layout;
use crate::{format_endpoint, ConnectionProtocol, SavedHost, Shellumi};
use gpui::{
    div, prelude::*, px, Context, Div, Focusable, FontWeight, IntoElement, ParentElement, Stateful,
    Styled, Window,
};
use shellumi_core::winrm::WinRmTransport;
use shellumi_ui::components::action_icon::ActionIcon;

use crate::hosts_view::{group_search_key, host_group_choices, resolve_host_group};

impl Shellumi {
    /// Render the unified Host Inspector for viewing or editing a host.
    pub(crate) fn render_host_inspector(
        &mut self,
        host_id: Option<i64>,
        mode: InspectorMode,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) -> Div {
        match mode {
            InspectorMode::View => self.render_host_view_inspector(host_id, window, cx),
            InspectorMode::Edit | InspectorMode::Create => {
                self.render_host_edit_inspector(host_id, mode == InspectorMode::Create, window, cx)
            }
        }
    }

    /// Render host inspector in View mode.
    fn render_host_view_inspector(
        &mut self,
        host_id: Option<i64>,
        _window: &mut Window,
        cx: &mut Context<Self>,
    ) -> Div {
        let hosts = match &self.hosts {
            crate::HostState::Loaded(hosts) => hosts.as_slice(),
            _ => &[],
        };

        let host = host_id.and_then(|id| hosts.iter().find(|h| h.id == id));

        let Some(host) = host else {
            return InspectorShell::new(
                div().p_3().child("Host not found"),
                div()
                    .p_3()
                    .child("The selected host does not exist or was deleted."),
                None::<Div>,
                self.active_inspector_width(),
            );
        };

        let host_clone = host.clone();
        let sftp_host = host.clone();
        let host_name = host.name.clone();
        let id_val = host.id;
        let supports_sftp = host.protocol().supports_sftp();
        let is_remote_desktop = host.protocol().is_graphical();
        let detail_row = |label, value| {
            if is_remote_desktop {
                Self::remote_desktop_detail_row(label, value)
            } else {
                self.render_detail_row(label, value)
            }
        };
        let protocol_display = host.protocol().display_name().to_string();

        let badge = div()
            .px_2()
            .py_0p5()
            .rounded_md()
            .bg(rgb(MacTheme::BADGE_NAVY))
            .text_xs()
            .font_weight(FontWeight::SEMIBOLD)
            .text_color(rgb(MacTheme::ACCENT_BLUE))
            .child(protocol_display.clone());

        let edit_btn = AppButton::with_icon(
            "inspector-edit-host-btn",
            "Edit",
            ButtonVariant::Secondary,
            ActionIcon::Edit,
        )
        .on_click(cx.listener(move |app, _, _, cx| {
            app.open_host_inspector(Some(id_val), InspectorMode::Edit, cx);
        }));

        let close_btn = InspectorShell::close_button(
            "close-host-inspector-btn",
            false,
            |app, _, _, cx| {
                app.inspector_close(cx);
            },
            cx,
        );

        let header = InspectorShell::header(
            host.name.clone(),
            Some(format_endpoint(
                host.destination.username(),
                host.destination.host(),
                host.destination.port().get(),
            )),
            Some(badge.into_any_element()),
            None,
            Some(close_btn),
        );

        // Body content
        let mut body = div().flex().flex_col().gap_3();
        if let Some(logo) = self.saved_host_logo(host) {
            body = body.child(
                div()
                    .flex()
                    .items_center()
                    .gap_2()
                    .child(crate::ui::icon::render_icon(logo, false, 22.0))
                    .child(caption(
                        shellumi_core::host_logo::label(logo).unwrap_or("Host logo"),
                    )),
            );
        }

        let connect_btn = AppButton::with_icon(
            "inspector-connect-btn",
            if is_remote_desktop {
                "Connect Desktop"
            } else {
                "Connect"
            },
            ButtonVariant::Primary,
            ActionIcon::Play,
        )
        .on_click(cx.listener(move |app, _, window, cx| {
            app.connect(&host_clone, window, cx);
        }));
        let mut footer_actions = vec![edit_btn.into_any_element()];

        if host.protocol() == ConnectionProtocol::Ssh && self.desktop.preferences.allow_ssh_v1 {
            let legacy_host = host.clone();
            footer_actions.push(
                AppButton::with_icon(
                    "inspector-ssh-v1-btn",
                    "Connect SSHv1",
                    ButtonVariant::Secondary,
                    ActionIcon::Confirm,
                )
                .on_click(cx.listener(move |app, _, window, cx| {
                    app.launch_ssh_v1(&legacy_host, window, cx);
                }))
                .into_any_element(),
            );
        }

        // SFTP button (if supported)
        if supports_sftp {
            footer_actions.push(
                AppButton::with_icon(
                    "inspector-sftp-btn",
                    "SFTP",
                    ButtonVariant::Secondary,
                    ActionIcon::Folder,
                )
                .on_click(cx.listener(move |app, _, window, cx| {
                    app.connect_sftp(&sftp_host, window, cx);
                }))
                .into_any_element(),
            );
        }

        // Connection section
        let mut conn_items = div().flex().flex_col().gap_1();
        conn_items = conn_items
            .child(detail_row(
                "Destination",
                format_endpoint(
                    host.destination.username(),
                    host.destination.host(),
                    host.destination.port().get(),
                ),
            ))
            .child(detail_row("Protocol", protocol_display))
            .child(detail_row("Port", host.destination.port().to_string()));
        if !is_remote_desktop && !host.destination.username().is_empty() {
            conn_items = conn_items.child(detail_row(
                "Username",
                host.destination.username().to_string(),
            ));
        }
        body = body.child(simple_section("Connection Details", conn_items));
        if host.protocol() == ConnectionProtocol::WinRm {
            let options = crate::winrm_host_options::WinRmHostOptions::from_config(
                host.protocol_config.as_deref(),
            );
            let mut transport = div().flex().flex_col().gap_2();
            if options.transport == WinRmTransport::Http {
                transport = transport.child(caption(
                    "HTTP uses encrypted WinRM messages but has no TLS certificate check.",
                ));
            } else if options
                .allows_tls_exception(host.destination.host(), host.destination.port().get())
            {
                let vault_id = self.active_vault_id.clone();
                let selected_host = host.clone();
                transport = transport.child(caption(
                    "Normal Connect verifies the certificate. Skip it only if you already trust this endpoint.",
                ));
                if cfg!(target_os = "windows") {
                    transport = transport.child(
                        AppButton::with_icon(
                            "inspector-winrm-connect-skip-tls-once",
                            "Connect without TLS verification",
                            ButtonVariant::Secondary,
                            ActionIcon::Lock,
                        )
                        .on_click(cx.listener(
                            move |app, _, window, cx| {
                                app.open_winrm_inspector_exception(
                                    &selected_host,
                                    &vault_id,
                                    window,
                                    cx,
                                );
                            },
                        )),
                    );
                }
            } else {
                transport = transport.child(caption("HTTPS verifies the server certificate."));
            }
            body = body.child(simple_section(
                if options.transport == WinRmTransport::Http {
                    "WinRM over HTTP"
                } else {
                    "WinRM over HTTPS"
                },
                transport,
            ));
        }

        // Group & Tags section
        let group_name_str = host.group_name.clone().unwrap_or_else(|| "— (Root)".into());
        let group_for_nav = host.group_name.clone();

        let group_value = div()
            .id("inspector-host-group-link")
            .min_w_0()
            .text_xs()
            .font_weight(FontWeight::MEDIUM)
            .text_color(accent_blue())
            .cursor_pointer()
            .hover(|s| s.underline())
            .on_click(cx.listener(move |app, _, _, cx| {
                if let Some(ref g_name) = group_for_nav {
                    app.inspector_select_group(g_name, cx);
                }
            }))
            .child(group_name_str);
        let group_row = if is_remote_desktop {
            Self::remote_desktop_detail_layout("Group", group_value)
        } else {
            div()
                .flex()
                .items_center()
                .justify_between()
                .py_1()
                .child(div().text_xs().text_color(text_secondary()).child("Group"))
                .child(group_value)
        };

        let tags_str = if host.tags.is_empty() {
            "—".into()
        } else {
            host.tags.join(", ")
        };
        body = body.child(
            div()
                .flex()
                .flex_col()
                .gap_1()
                .child(group_row)
                .child(detail_row("Tags", tags_str)),
        );

        // Authentication & Security (protocol-aware)
        let caps = shellumi_core::ProtocolCapabilities::for_protocol(host.protocol());
        let auth_meta = host
            .protocol_config
            .as_deref()
            .and_then(|c| serde_json::from_str::<crate::HostAuthMetadata>(c).ok())
            .unwrap_or_default();

        let (auth_label, auth_value) = if !caps.allows_saved_identity && !caps.allows_ask_on_connect
        {
            if caps.allows_no_auth {
                ("Authentication", "No remote authentication".to_string())
            } else {
                ("Authentication", "Interactive remote login".to_string())
            }
        } else if host.auth_dependency_unresolved {
            (
                "Authentication",
                format!(
                    "Unresolved synchronized identity ({})",
                    host.unresolved_identity_name
                        .as_deref()
                        .unwrap_or("pending sync")
                ),
            )
        } else if let Some(identity_id) = host.identity_id {
            let id_summary = self
                .identities
                .iter()
                .find(|i| i.id == identity_id)
                .map(|i| format!("{} ({})", i.name, i.auth_method))
                .unwrap_or_else(|| format!("Identity #{}", identity_id));
            ("Saved Identity", id_summary)
        } else if auth_meta.vault_host_password {
            (
                "Credential",
                "Password stored in this encrypted vault".into(),
            )
        } else if auth_meta.host_secret_ref.is_some()
            || auth_meta.host_key_path.is_some()
            || auth_meta.host_passphrase_ref.is_some()
        {
            (
                "Credential",
                if let Some(kp) = &auth_meta.host_key_path {
                    format!("Host-private SSH key ({kp})")
                } else {
                    "Host-private credential configured".to_string()
                },
            )
        } else if auth_meta.auth_mode.as_deref() == Some("inherit_group") {
            ("Authentication", "Inherit from host group".to_string())
        } else if auth_meta.auth_mode.as_deref() == Some("no_auth") && caps.allows_no_auth {
            ("Authentication", "No authentication".to_string())
        } else {
            ("Authentication", "Ask on connect".to_string())
        };

        let mut auth_items = div()
            .flex()
            .flex_col()
            .gap_1()
            .child(detail_row(auth_label, auth_value));
        if caps.supports_username
            && !matches!(
                host.destination.username(),
                "" | "-" | shellumi_core::group::INHERITED_USERNAME
            )
        {
            auth_items = auth_items.child(detail_row(
                "Username",
                host.destination.username().to_string(),
            ));
        }
        if host.is_rdp() {
            if let Some(cfg) = host.rdp_config() {
                if let Some(ref dom) = cfg.domain {
                    if !dom.is_empty() {
                        auth_items = auth_items.child(detail_row("Domain", dom.clone()));
                    }
                }
            }
        }
        body = body.child(simple_section("Authentication", auth_items));

        // Proxy / Jump Host (if present)
        if let Some(ref jump) = host.jump_host {
            if !jump.trim().is_empty() {
                let proxy_items = div()
                    .flex()
                    .flex_col()
                    .gap_1()
                    .child(detail_row("Jump Host", jump.clone()));
                body = body.child(simple_section("Proxy", proxy_items));
            }
        }

        // Protocol Specifics (RDP / VNC)
        if host.is_rdp() {
            if let Some(cfg) = host.rdp_config() {
                let rdp_items = div()
                    .flex()
                    .flex_col()
                    .gap_1()
                    .child(detail_row(
                        "Resolution",
                        format!("{}x{}", cfg.screen_width, cfg.screen_height),
                    ))
                    .child(detail_row(
                        "Color Depth",
                        format!("{} bit", cfg.color_depth),
                    ))
                    .child(detail_row(
                        "View Only",
                        if cfg.view_only { "Yes" } else { "No" }.to_string(),
                    ))
                    .child(detail_row(
                        "TLS Strict",
                        if cfg.tls_strict {
                            "Enabled"
                        } else {
                            "Disabled"
                        }
                        .to_string(),
                    ));
                body = body.child(simple_section("RDP Options", rdp_items));
            }
        } else if host.is_vnc() {
            if let Some(cfg) = host.vnc_config() {
                let vnc_items = div()
                    .flex()
                    .flex_col()
                    .gap_1()
                    .child(detail_row(
                        "Resolution",
                        format!("{}x{}", cfg.width, cfg.height),
                    ))
                    .child(detail_row(
                        "Color Depth",
                        format!("{} bit", cfg.color_depth),
                    ))
                    .child(detail_row(
                        "View Only",
                        if cfg.view_only { "Yes" } else { "No" }.to_string(),
                    ));
                body = body.child(simple_section("VNC Options", vnc_items));
            }
        }

        let delete = InspectorShell::trash("inspector-delete-host-btn", "Delete Host").on_click(
            cx.listener(move |app, _, _, cx| {
                app.delete_confirm = Some(crate::DeleteTarget::Host(id_val, host_name.clone()));
                cx.notify();
            }),
        );
        InspectorShell::new(
            header,
            body,
            Some(InspectorShell::footer_actions(
                footer_actions
                    .into_iter()
                    .chain(std::iter::once(connect_btn.into_any_element())),
                Some(delete.into_any_element()),
            )),
            self.active_inspector_width(),
        )
    }

    fn remote_desktop_detail_layout(label: &str, value: impl IntoElement) -> Div {
        div()
            .flex()
            .items_start()
            .gap_2()
            .py_1()
            .text_xs()
            .child(
                div()
                    .w(px(92.0))
                    .flex_shrink_0()
                    .text_color(text_secondary())
                    .child(label.to_string()),
            )
            .child(div().flex_1().min_w_0().child(value))
    }

    fn remote_desktop_detail_row(label: &str, value: String) -> Div {
        Self::remote_desktop_detail_layout(
            label,
            div()
                .font_weight(FontWeight::MEDIUM)
                .text_color(text_primary())
                .child(value),
        )
    }

    /// Render host inspector in Edit or Create mode.
    fn render_host_edit_inspector(
        &mut self,
        _host_id: Option<i64>,
        is_create: bool,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) -> Div {
        self.observe_host_group_focus(window, cx);
        let Some(form) = &self.form else {
            return InspectorShell::new(
                div().p_3().child("Form not initialized"),
                div().p_3().child("Host form data is missing."),
                None::<Div>,
                self.active_inspector_width(),
            );
        };

        let title = if is_create { "New Host" } else { "Edit Host" };

        let back_btn = InspectorShell::close_button(
            "close-host-edit-inspector-btn",
            true,
            |app, _, _, cx| {
                app.inspector_back(cx);
            },
            cx,
        );

        let header = InspectorShell::header(
            title,
            Some("Configure connection and credentials"),
            None,
            None,
            Some(back_btn),
        );

        let proto = form.protocol;
        let draft_gen = form.draft_generation;
        let caps = shellumi_core::ProtocolCapabilities::for_protocol(proto);

        // Essential connection information remains visible. Optional settings
        // are independent disclosures; collapsing a section never resets its draft.
        let mut form_body = div()
            .w_full()
            .min_w_0()
            .flex()
            .flex_col()
            .gap_3()
            .child(required_field("Name", form.name.clone()))
            .child(self.render_protocol_selector(form, cx));

        if let Some(warning_msg) = caps.cleartext_warning {
            form_body = form_body.child(inline_notice(None, warning_msg, true));
        }

        if proto == ConnectionProtocol::WinRm {
            form_body = form_body.child(simple_field(
                "Transport",
                super::choices::compact_choices(
                    "winrm-transport",
                    [
                        (WinRmTransport::Https, "HTTPS"),
                        (WinRmTransport::Http, "HTTP"),
                    ],
                    Some(form.winrm_transport),
                    cx,
                    move |app, transport, cx| {
                        app.apply_host_edit(
                            draft_gen,
                            crate::HostEditEvent::SetWinRmTransport(transport),
                            cx,
                        )
                    },
                ),
            ));
        }

        if proto == ConnectionProtocol::Serial {
            if form.invalid_serial_profile {
                form_body = form_body.child(inline_notice(
                    None,
                    "Saved serial settings could not be read. Confirm the device and enter a baud rate or select a preset before saving.",
                    true,
                ));
            }
            form_body = form_body
                .child(self.render_serial_device_picker(form, cx))
                .child(required_field("Baud Rate", form.serial_baud.clone()))
                .child(
                    AppButton::with_icon(
                        "serial-console-preset",
                        "Console: 9600 8N1",
                        ButtonVariant::Secondary,
                        ActionIcon::Confirm,
                    )
                    .on_click(cx.listener(move |app, _, _, cx| {
                        app.apply_host_edit(
                            draft_gen,
                            crate::HostEditEvent::ApplySerialConsolePreset,
                            cx,
                        );
                    })),
                );
        } else if proto == ConnectionProtocol::Local {
            form_body = form_body.child(inline_notice(
                None,
                "Launches your local system shell without remote network credentials.",
                false,
            ));
        } else {
            form_body = form_body.child(
                div()
                    .flex()
                    .items_end()
                    .gap_2()
                    .child(
                        div()
                            .flex_1()
                            .min_w_0()
                            .child(required_field("Address", form.hostname.clone())),
                    )
                    .child(
                        div()
                            .w(px(82.0))
                            .flex_shrink_0()
                            .child(required_field("Port", form.port.clone())),
                    ),
            );
        }

        form_body = form_body.child(self.render_host_group_picker(form, cx));

        if proto == ConnectionProtocol::WinRm {
            if form.winrm_transport == WinRmTransport::Https {
                let exception = form.winrm_tls_exception_enabled(cx);
                form_body = form_body.child(
                    crate::ui::components::toggle_switch(
                        "winrm-allow-tls-exception",
                        exception,
                        false, "Allow skipping TLS verification",
                    ).on_click(cx.listener(move |app, _, _, cx| {
                        app.apply_host_edit(draft_gen, crate::HostEditEvent::ToggleWinRmTlsException, cx);
                    })),
                ).child(caption(if exception {
                    "Shows a separate Connect without TLS verification button after saving. Skipping verification exposes the connection to impersonation."
                } else {
                    "Connect verifies the server certificate by default."
                }));
            } else {
                form_body = form_body.child(inline_notice(
                    None,
                    "HTTP uses encrypted WinRM messages and Windows authentication, not TLS. Shellumi does not change Windows trust settings.",
                    false,
                ));
            }
        }
        if caps.allows_saved_identity
            || caps.allows_ask_on_connect
            || caps.supports_domain
            || caps.cleartext_warning.is_some()
        {
            form_body = form_body.child(self.render_host_auth_section(form, &caps, cx));
        } else if caps.supports_username {
            form_body = form_body.child(required_field("Username", form.username.clone()));
        }

        form_body = form_body
            .child(simple_field("Tags (optional)", form.tags.clone()))
            .child(self.render_host_logo_picker(form, cx));

        if proto == ConnectionProtocol::Serial {
            let options = self.render_serial_options(
                draft_gen,
                form.serial_data_bits,
                form.serial_parity,
                form.serial_stop_bits,
                form.serial_flow_control,
                cx,
            );
            form_body = form_body.child(self.host_inspector_disclosure(
                form,
                1,
                "Serial Settings",
                options,
                cx,
            ));
        }

        if caps.supports_jump_host {
            form_body = form_body.child(self.host_inspector_disclosure(
                form,
                3,
                "Proxy / Jump Host",
                simple_field("Jump Host / Bastion", form.jump_host.clone()),
                cx,
            ));
        }

        if caps.supports_startup_snippet
            || caps.supports_display_options
            || proto == ConnectionProtocol::Ssh
        {
            let mut advanced = div().w_full().min_w_0().flex().flex_col().gap_3();
            if proto == ConnectionProtocol::Ssh {
                let detected = match &self.hosts {
                    crate::HostState::Loaded(hosts) => hosts
                        .iter()
                        .find(|host| Some(host.id) == form.id)
                        .and_then(|host| self.detected_host_logo(host)),
                    _ => None,
                };
                let config = form.protocol_config.as_deref();
                let cisco = [
                    form.host_logo,
                    detected,
                    crate::host_logo::discovered_logo(config),
                ]
                .into_iter()
                .any(shellumi_core::host_logo::is_cisco);
                let separate = shellumi_core::host_logo::separate_ssh_monitor(
                    config,
                    cisco.then_some("os_cisco_switch"),
                );
                advanced = advanced
                    .child(
                        crate::ui::components::toggle_switch(
                            "ssh-separate-terminal-monitor",
                            separate,
                            self.desktop.preferences.animations_enabled, "Use separate SSH connection for terminal monitoring",
                        )
                        .cursor_pointer()
                        .on_click(cx.listener(move |app, _, _, cx| {
                            app.apply_host_edit(draft_gen, crate::HostEditEvent::SetSeparateSshMonitor(!separate), cx);
                        })),
                    )
                    .child(inline_notice(
                        None,
                        if cisco {
                            "Defaults on for Cisco devices. Cisco resource collection is still unavailable."
                        } else {
                            "Uses a separate sign-in rather than a channel on this session. Requires trusted SSH and noninteractive credentials. Save and reconnect to apply."
                        },
                        true,
                    ));
                let enabled = shellumi_core::connection::legacy_rsa_host_key_enabled(
                    form.protocol_config.as_deref(),
                );
                advanced = advanced
                    .child(
                        crate::ui::components::toggle_switch(
                            "ssh-legacy-rsa-host-key",
                            enabled,
                            false, "Allow legacy RSA host signatures",
                        )
                        .cursor_pointer()
                        .on_click(cx.listener(move |app, _, _, cx| {
                            app.apply_host_edit(
                                draft_gen,
                                crate::HostEditEvent::ToggleLegacyRsaHostKey,
                                cx,
                            );
                        })),
                    )
                    .child(inline_notice(
                        None,
                        "Only for trusted older SSH servers that require ssh-rsa (SHA-1). Verify the server fingerprint independently. This choice is local to this device.",
                        true,
                    ));
            }
            if caps.supports_startup_snippet {
                advanced = advanced.child(simple_field(
                    "Startup Snippet",
                    form.startup_snippet.clone(),
                ));
            }
            if caps.supports_display_options {
                advanced = advanced
                    .child(required_field("Display Width", form.rd_width.clone()))
                    .child(required_field("Display Height", form.rd_height.clone()))
                    .child(self.render_rd_options(form, cx));
            }
            form_body = form_body.child(self.host_inspector_disclosure(
                form,
                4,
                "Advanced Settings",
                advanced,
                cx,
            ));
        }

        // Footer with Cancel, Save, and optional error notice
        let mut footer = InspectorShell::footer_surface().flex().flex_col().gap_2();

        if let Some(ref err) = self.form_error {
            footer = footer.child(crate::ui::components::error_notice(err.clone()));
        }

        let is_saving = self.saving;
        let buttons_row = div()
            .flex()
            .items_center()
            .justify_end()
            .gap_2()
            .child(
                AppButton::with_icon(
                    "inspector-cancel-btn",
                    "Cancel",
                    ButtonVariant::Ghost,
                    ActionIcon::Close,
                )
                .on_click(cx.listener(|app, _, _, cx| {
                    if !app.saving {
                        app.inspector_back(cx);
                    }
                })),
            )
            .child(if is_saving {
                AppButton::with_icon(
                    "inspector-save-btn",
                    "Saving…",
                    ButtonVariant::Secondary,
                    ActionIcon::Save,
                )
            } else {
                AppButton::with_icon(
                    "inspector-save-btn",
                    if is_create { "Create" } else { "Save" },
                    ButtonVariant::Primary,
                    ActionIcon::Save,
                )
                .on_click(cx.listener(|app, _, _, cx| {
                    app.save_host(cx);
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

    fn observe_host_group_focus(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        let Some(form) = self.form.as_mut() else {
            return;
        };
        if form.group_focus_subscriptions.is_some() {
            return;
        }
        let input = form.group.clone();
        let focus = input.focus_handle(cx);
        let entity = input.entity_id();
        let on_focus = cx.on_focus(&focus, window, move |app, _, cx| {
            if let Some(form) = app.form.as_mut().filter(|f| f.group.entity_id() == entity) {
                form.group_picker_open = true;
                form.group_highlight = None;
                form.protocol_picker_open = false;
                form.identity_picker_open = false;
                cx.notify();
            }
        });
        let on_blur = cx.on_blur(&focus, window, move |app, _, cx| {
            if let Some(form) = app.form.as_mut().filter(|f| f.group.entity_id() == entity) {
                form.group_picker_open = false;
                cx.notify();
            }
        });
        if let Some(form) = self.form.as_mut() {
            form.group_focus_subscriptions = Some((on_focus, on_blur));
        }
    }

    fn render_host_group_picker(&self, form: &crate::HostForm, cx: &mut Context<Self>) -> Div {
        let input = form.group.clone();
        let entity = input.entity_id();
        let selected = input.read(cx).value().trim().to_string();
        let groups = &self.desktop.groups;
        let hosts = match &self.hosts {
            crate::HostState::Loaded(hosts) => hosts.as_slice(),
            _ => &[],
        };
        let assignments = || hosts.iter().filter_map(|host| host.group_name.as_deref());
        let resolved = resolve_host_group(groups, &selected);
        let is_new = !selected.is_empty()
            && matches!(resolved, Ok(None))
            && !assignments().any(|name| group_search_key(name) == group_search_key(&selected));
        let mut options = Vec::new();
        if form.group_picker_open {
            options.extend(
                host_group_choices(groups, assignments(), &selected)
                    .into_iter()
                    .map(|(name, label)| (name.to_owned(), label)),
            );
            if is_new {
                options.push((selected.clone(), format!("Create “{selected}” on save")));
            }
            if !selected.is_empty() {
                options.push((String::new(), "No group".to_string()));
            }
        }
        let names: Vec<_> = options.iter().map(|(name, _)| name.clone()).collect();
        let select = move |app: &mut Shellumi, name: &str, cx: &mut Context<Self>| {
            if let Some(form) = app.form.as_mut().filter(|f| f.group.entity_id() == entity) {
                form.group_picker_open = false;
                form.group.update(cx, |input, cx| input.set_value(name, cx));
                cx.notify();
            }
        };
        let trigger = div()
            .id("host-group-search")
            .on_mouse_down(
                gpui::MouseButton::Left,
                cx.listener(move |app, _, _, cx| {
                    if let Some(form) = app.form.as_mut().filter(|f| f.group.entity_id() == entity)
                    {
                        if !form.group_picker_open {
                            form.group_picker_open = true;
                            form.group_highlight = None;
                            cx.notify();
                        }
                    }
                }),
            )
            .on_key_down(cx.listener(move |app, event: &gpui::KeyDownEvent, _, cx| {
                let Some(form) = app.form.as_mut().filter(|f| f.group.entity_id() == entity) else {
                    return;
                };
                match event.keystroke.key.as_str() {
                    "down" if !form.group_picker_open => {
                        form.group_picker_open = true;
                        form.group_highlight = None;
                    }
                    "down" if !names.is_empty() => {
                        form.group_highlight = Some(
                            form.group_highlight
                                .map_or(0, |i| (i + 1).min(names.len() - 1)),
                        );
                    }
                    "up" if !names.is_empty() => {
                        form.group_highlight = Some(
                            form.group_highlight
                                .map_or(names.len() - 1, |i| i.saturating_sub(1)),
                        );
                    }
                    "enter" if form.group_picker_open => {
                        let picked = form.group_highlight.and_then(|i| names.get(i));
                        form.group_picker_open = false;
                        if let Some(name) = picked {
                            select(app, name, cx);
                        }
                    }
                    "escape" if form.group_picker_open => form.group_picker_open = false,
                    _ => return,
                }
                cx.stop_propagation();
                cx.notify();
            }))
            .child(input);
        let menu = form.group_picker_open.then(|| {
            let mut menu = div().id("host-group-options");
            if resolved.is_err() {
                menu = menu.child(caption("Several groups match. Choose a group by its path."));
            }
            if options.is_empty() {
                return menu.child(caption("Type a group name to search or create it."));
            }
            let selected_name = resolved
                .ok()
                .flatten()
                .map_or(selected.as_str(), |group| group.name.as_str());
            for (index, (name, label)) in options.into_iter().enumerate() {
                let active = form
                    .group_highlight
                    .map_or(name == selected_name, |i| i == index);
                menu = menu.child(
                    combo_box_option(("host-group-choice", index), label, active)
                        .on_click(cx.listener(move |app, _, _, cx| select(app, &name, cx))),
                );
            }
            menu
        });
        let field = simple_field(
            "Group (optional)",
            shellumi_ui::components::form::inline_picker(trigger, menu),
        );
        if is_new && !form.group_picker_open {
            field.child(caption(
                "A new group will be created when you save this host.",
            ))
        } else {
            field
        }
    }

    fn render_host_logo_picker(&self, form: &crate::HostForm, cx: &mut Context<Self>) -> Div {
        let generation = form.draft_generation;
        let open = form.host_logo_picker_open;
        let chosen = form.host_logo;
        let name = chosen
            .and_then(shellumi_core::host_logo::label)
            .unwrap_or("Automatic / protocol icon");
        let trigger = combo_box_trigger("host-logo-picker", name, open).on_click(cx.listener(
            move |app, _, _, cx| {
                if app.saving {
                    return;
                }
                if let Some(form) = app
                    .form
                    .as_mut()
                    .filter(|form| form.draft_generation == generation)
                {
                    form.host_logo_picker_open = !form.host_logo_picker_open;
                    form.protocol_picker_open = false;
                    form.identity_picker_open = false;
                    cx.notify();
                }
            },
        ));
        let menu = open.then(|| {
            let mut menu = div().id("host-logo-options").flex().flex_col();
            let automatic = std::iter::once((None, "Automatic / protocol icon"));
            let logos = shellumi_core::host_logo::HOST_LOGOS
                .iter()
                .map(|&(icon, label)| (Some(icon), label));
            for (index, (icon, label)) in automatic.chain(logos).enumerate() {
                let option = combo_box_option(("host-logo-option", index), label, chosen == icon);
                let option = if let Some(icon) = icon {
                    option.child(crate::ui::icon::render_icon(icon, false, 18.0))
                } else {
                    option
                };
                menu = menu.child(option.on_click(cx.listener(move |app, _, _, cx| {
                    if app.saving {
                        return;
                    }
                    if let Some(form) = app
                        .form
                        .as_mut()
                        .filter(|form| form.draft_generation == generation)
                    {
                        let changed = form.host_logo != icon;
                        form.host_logo = icon;
                        form.host_logo_picker_open = false;
                        if changed {
                            app.inspector_mark_dirty(cx);
                        }
                        cx.notify();
                    }
                })));
            }
            menu
        });
        simple_field(
            "Host logo (optional)",
            div()
                .flex()
                .items_center()
                .gap_2()
                .child(crate::ui::icon::render_icon(
                    chosen.unwrap_or("server"),
                    false,
                    20.0,
                ))
                .child(combo_box(trigger, menu, self.host_combo_width())),
        )
    }

    /// A generation-checked disclosure; optional fields are not discarded.
    fn host_inspector_disclosure(
        &self,
        form: &crate::HostForm,
        index: usize,
        title: &str,
        body: impl IntoElement,
        cx: &mut Context<Self>,
    ) -> Div {
        let expanded = form.inspector_expanded[index];
        let generation = form.draft_generation;
        let mut section = div().w_full().min_w_0().flex().flex_col().gap_2().child(
            disclosure_header(("host-disclosure", index), title.to_owned(), expanded).on_click(
                cx.listener(move |app, _, _, cx| {
                    if let Some(form) = app.form.as_mut() {
                        if form.draft_generation == generation {
                            form.inspector_expanded[index] = !form.inspector_expanded[index];
                            cx.notify();
                        }
                    }
                }),
            ),
        );
        if expanded {
            section = section.child(div().w_full().min_w_0().child(body));
        }
        section
    }

    /// Shared floating combo box for the protocol selection.
    fn render_protocol_selector(&self, form: &crate::HostForm, cx: &mut Context<Self>) -> Div {
        let current = form.protocol;
        let generation = form.draft_generation;
        let expanded = form.protocol_picker_open;
        let trigger = combo_box_trigger("host-protocol-picker", current.display_name(), expanded)
            .on_click(cx.listener(move |app, _, _, cx| {
                if let Some(form) = app.form.as_mut() {
                    if form.draft_generation == generation {
                        form.protocol_picker_open = !form.protocol_picker_open;
                        form.identity_picker_open = false;
                        cx.notify();
                    }
                }
            }));
        let menu = expanded.then(|| {
            let mut list = div().id("host-protocol-options");
            for protocol in [
                ConnectionProtocol::Ssh,
                ConnectionProtocol::Rdp,
                ConnectionProtocol::WinRm,
                ConnectionProtocol::Vnc,
                ConnectionProtocol::Serial,
                ConnectionProtocol::Telnet,
                ConnectionProtocol::Mosh,
                ConnectionProtocol::Local,
            ] {
                list = list.child(
                    combo_box_option(
                        gpui::SharedString::from(format!("proto-opt-{}", protocol.display_name())),
                        protocol.display_name(),
                        current == protocol,
                    )
                    .on_click(cx.listener(move |app, _, _, cx| {
                        if let Some(form) = app.form.as_mut() {
                            if form.draft_generation != generation {
                                return;
                            }
                            form.protocol_picker_open = false;
                        } else {
                            return;
                        }
                        app.apply_host_edit(
                            generation,
                            crate::HostEditEvent::SetProtocol(protocol),
                            cx,
                        );
                        cx.notify();
                    })),
                );
            }
            list
        });
        required_field(
            "Protocol",
            combo_box(trigger, menu, self.host_combo_width()),
        )
    }

    fn host_combo_width(&self) -> f32 {
        (self.active_inspector_width().unwrap_or(400.0) - 32.0).max(240.0)
    }

    /// Render capability-driven Authentication section in Host Edit/Create mode.
    fn render_host_auth_section(
        &self,
        form: &crate::HostForm,
        caps: &shellumi_core::ProtocolCapabilities,
        cx: &mut Context<Self>,
    ) -> Div {
        let draft_gen = form.draft_generation;
        let mut section = div().flex().flex_col().gap_3();
        let auth_source = self.effective_host_auth_source(form, cx);

        if !caps.allows_saved_identity && !caps.allows_ask_on_connect {
            if caps.supports_username {
                section = section.child(required_field("Username", form.username.clone()));
            }
            if caps.supports_domain {
                section = section.child(simple_field("Domain (optional)", form.rd_domain.clone()));
            }
            return section.child(caption(
                "Enter credentials in the remote session after connecting.",
            ));
        }
        use crate::HostAuthSourceKind as Source;
        let inherited = self.host_group_identity(form, cx);
        let mut sources = Vec::new();
        if caps.allows_group_inheritance {
            sources.push((
                Source::InheritGroup,
                if inherited.is_some() {
                    "Use group sign-in (recommended)"
                } else {
                    "Use group sign-in"
                },
            ));
        }
        if caps.allows_saved_identity {
            sources.push((Source::ExistingIdentity, "Use a saved identity"));
        }
        if caps.allows_ask_on_connect {
            sources.push((Source::AskOnConnect, "Ask when connecting"));
        }
        let can_save_host_password = self.active_vault_supports_host_password(form.protocol);
        if caps.allows_saved_identity
            || can_save_host_password
            || auth_source == Source::EnterCredentials
        {
            sources.push((Source::EnterCredentials, "Enter credentials"));
        }
        if caps.allows_no_auth {
            sources.push((Source::NoAuthentication, "No authentication"));
        }
        let expanded = form.auth_source_picker_open;
        let label = sources
            .iter()
            .find(|(kind, _)| *kind == auth_source)
            .map_or("Choose sign-in method", |(_, label)| *label);
        let trigger = combo_box_trigger("host-sign-in-choice", label, expanded).on_click(
            cx.listener(move |app, _, _, cx| {
                if let Some(form) = app
                    .form
                    .as_mut()
                    .filter(|f| f.draft_generation == draft_gen)
                {
                    form.auth_source_picker_open = !form.auth_source_picker_open;
                    form.identity_picker_open = false;
                    form.protocol_picker_open = false;
                    cx.notify();
                }
            }),
        );
        let menu = expanded.then(|| {
            let mut list = div().id("host-sign-in-options");
            for (index, (source, label)) in sources.into_iter().enumerate() {
                list = list.child(
                    combo_box_option(("host-auth-src", index), label, source == auth_source)
                        .on_click(cx.listener(move |app, _, _, cx| {
                            if source == auth_source {
                                if let Some(form) = app
                                    .form
                                    .as_mut()
                                    .filter(|form| form.draft_generation == draft_gen)
                                {
                                    form.auth_source_picker_open = false;
                                    cx.notify();
                                }
                            } else {
                                app.apply_host_edit(
                                    draft_gen,
                                    crate::HostEditEvent::SetAuthSource(source),
                                    cx,
                                );
                            }
                        })),
                );
            }
            list
        });
        section = section.child(simple_field(
            "Sign in with",
            combo_box(trigger, menu, self.host_combo_width()),
        ));

        if caps.supports_username
            && auth_source != Source::NoAuthentication
            && !matches!(auth_source, Source::InheritGroup | Source::ExistingIdentity)
        {
            let optional = self.host_inherited_username(form, cx).is_some()
                || (form.protocol == ConnectionProtocol::Vnc
                    && form.credential_kind != shellumi_core::CredentialKind::VncUsernamePassword);
            section = section.child(if optional {
                simple_field("Username (optional)", form.username.clone())
            } else {
                required_field("Username", form.username.clone())
            });
        }
        if caps.supports_domain && auth_source != Source::NoAuthentication {
            section = section.child(simple_field("Domain (optional)", form.rd_domain.clone()));
        }

        match auth_source {
            crate::HostAuthSourceKind::ExistingIdentity => {
                section = section.child(self.render_compatible_identity_picker(
                    form.identity_id,
                    draft_gen,
                    caps,
                    cx,
                ));
            }
            crate::HostAuthSourceKind::EnterCredentials => {
                let methods = caps
                    .supported_credentials
                    .iter()
                    .copied()
                    .filter(|kind| *kind != shellumi_core::CredentialKind::None)
                    .map(|kind| {
                        (
                            kind,
                            match kind {
                                shellumi_core::CredentialKind::SshKey => "SSH key",
                                shellumi_core::CredentialKind::SshAgent => "Agent",
                                shellumi_core::CredentialKind::Interactive => "Interactive",
                                _ => kind.display_name(),
                            },
                        )
                    })
                    .collect::<Vec<_>>();
                if methods.len() > 1 {
                    section = section.child(simple_field(
                        "Method",
                        super::choices::compact_choices(
                            "inspector-credential-method",
                            methods,
                            Some(form.credential_kind),
                            cx,
                            move |app, kind, cx| {
                                app.apply_host_edit(
                                    draft_gen,
                                    crate::HostEditEvent::SetCredentialKind(kind),
                                    cx,
                                )
                            },
                        ),
                    ));
                }

                let has_vault_password = form
                    .protocol_config
                    .as_deref()
                    .and_then(|value| serde_json::from_str::<crate::HostAuthMetadata>(value).ok())
                    .is_some_and(|metadata| metadata.vault_host_password);
                use shellumi_core::SecretUpdateAction as SecretChange;
                let has_password = (form.host_secret_ref.is_some() || has_vault_password)
                    && form.credential_kind != shellumi_core::CredentialKind::SshKey;
                let has_passphrase = form.has_host_passphrase
                    && form.credential_kind == shellumi_core::CredentialKind::SshKey;
                let secret_actions = [
                    (SecretChange::Keep, "Keep"),
                    (SecretChange::Replace, "Replace"),
                    (SecretChange::Remove, "Remove"),
                ];
                if has_password {
                    section = section.child(simple_field(
                        if has_vault_password {
                            "Password saved in active vault"
                        } else {
                            "Password saved on this device"
                        },
                        super::choices::compact_choices(
                            "inspector-saved-password",
                            secret_actions,
                            Some(form.secret_update_action),
                            cx,
                            move |app, action, cx| {
                                app.apply_host_edit(
                                    draft_gen,
                                    crate::HostEditEvent::SetSecretUpdateAction(action),
                                    cx,
                                )
                            },
                        ),
                    ));
                }
                if has_passphrase {
                    section = section.child(simple_field(
                        "Saved key passphrase",
                        super::choices::compact_choices(
                            "inspector-saved-key-passphrase",
                            secret_actions,
                            Some(form.passphrase_update_action),
                            cx,
                            move |app, action, cx| {
                                app.apply_host_edit(
                                    draft_gen,
                                    crate::HostEditEvent::SetPassphraseUpdateAction(action),
                                    cx,
                                )
                            },
                        ),
                    ));
                }

                match form.credential_kind {
                    shellumi_core::CredentialKind::SshKey => {
                        section = section
                            .child(self.render_inspector_key_path(
                                "browse-host-private-key",
                                "SSH private key path",
                                form.persistence_choice
                                    == crate::HostPersistenceChoice::SaveAsIdentity,
                                super::identity::InspectorKeyPathOwner::Host,
                                &form.auth_key_path,
                                cx,
                            ))
                            .when(
                                !has_passphrase
                                    || form.passphrase_update_action == SecretChange::Replace,
                                |section| {
                                    section.child(crate::ui::components::PasswordField::new(
                                        "Key passphrase (optional)",
                                        form.auth_passphrase.clone(),
                                    ))
                                },
                            );
                    }
                    shellumi_core::CredentialKind::SshAgent
                    | shellumi_core::CredentialKind::Interactive
                    | shellumi_core::CredentialKind::None => {}
                    _ if !has_password || form.secret_update_action == SecretChange::Replace => {
                        section = section.child(
                            crate::ui::components::PasswordField::new(
                                "Password",
                                form.auth_password.clone(),
                            )
                            .required(
                                form.persistence_choice
                                    == crate::HostPersistenceChoice::SaveAsIdentity,
                            ),
                        );
                    }
                    _ => {}
                }

                use crate::HostPersistenceChoice as Storage;
                let password_entered = matches!(
                    form.credential_kind,
                    shellumi_core::CredentialKind::Password
                        | shellumi_core::CredentialKind::RdpPassword
                        | shellumi_core::CredentialKind::VncPassword
                        | shellumi_core::CredentialKind::VncUsernamePassword
                ) && !form.auth_password.read(cx).value().is_empty();
                let key_entered = form.credential_kind == shellumi_core::CredentialKind::SshKey
                    && !form.auth_key_path.read(cx).value().trim().is_empty();
                let creating_identity = form.persistence_choice == Storage::SaveAsIdentity;
                if password_entered && !creating_identity {
                    section = section.child(caption(if can_save_host_password {
                        "The password will be saved in the active encrypted vault. If Drive sync is enabled for this vault, the encrypted password syncs with its other records."
                    } else {
                        "This protocol or vault can’t save a password directly. Create a reusable identity or choose Ask when connecting."
                    }));
                }
                if (creating_identity || password_entered || key_entered)
                    && caps.allows_saved_identity
                {
                    section = section.child(
                        AppButton::with_icon(
                            "host-reusable-identity-action",
                            if creating_identity {
                                "Cancel identity creation"
                            } else {
                                "Save as reusable identity"
                            },
                            ButtonVariant::Secondary,
                            if creating_identity {
                                ActionIcon::Close
                            } else {
                                ActionIcon::Add
                            },
                        )
                        .on_click(cx.listener(move |app, _, _, cx| {
                            app.apply_host_edit(
                                draft_gen,
                                crate::HostEditEvent::SetPersistence(if creating_identity {
                                    Storage::SessionOnly
                                } else {
                                    Storage::SaveAsIdentity
                                }),
                                cx,
                            );
                        })),
                    );
                }
                if creating_identity {
                    section = section.child(caption(
                        "The identity belongs to the active vault. Its login password is encrypted in the vault; an SSH key passphrase stays on this device.",
                    ));
                    if password_entered {
                        section = section.child(caption(
                            "If these credentials already match an identity in this vault, Shellumi will reuse it.",
                        ));
                    }
                    section = section
                        .child(
                            crate::ui::components::TextField::new(
                                "New Identity Name",
                                form.new_identity_name.clone(),
                            )
                            .required(true),
                        )
                        .child(crate::ui::components::TextField::new(
                            "Identity Tags (optional)",
                            form.new_identity_tags.clone(),
                        ));
                }
            }
            crate::HostAuthSourceKind::AskOnConnect => {
                section = section.child(crate::ui::components::inline_notice(
                    None::<gpui::AnyElement>,
                    "You will be prompted for credentials when connecting.",
                    false,
                ));
            }
            crate::HostAuthSourceKind::InheritGroup => {
                section = section.child(crate::ui::components::inline_notice(
                    None::<gpui::AnyElement>,
                    self.host_group_identity(form, cx).map_or_else(
                        || "No compatible group identity is selected. Shellumi will ask for credentials if needed.".to_string(),
                        |identity| format!("Uses {} from this group or its nearest parent.", identity.name),
                    ),
                    false,
                ));
            }
            crate::HostAuthSourceKind::NoAuthentication => {
                section = section.child(crate::ui::components::inline_notice(
                    None::<gpui::AnyElement>,
                    "Connects without sending a password or key.",
                    true,
                ));
            }
        }

        if matches!(auth_source, Source::InheritGroup | Source::ExistingIdentity)
            && caps.supports_username
        {
            let inherited = self.host_inherited_username(form, cx);
            if auth_source == Source::InheritGroup
                && self.host_group_identity(form, cx).is_some_and(|identity| {
                    identity.password_secret_ref.as_deref()
                        == Some(shellumi_storage::VAULT_IDENTITY_PASSWORD_MARKER)
                })
            {
                if let Some(user) = inherited {
                    section = section.child(caption(format!("Group sign-in uses {user}.")));
                }
                return section;
            }
            if let Some(user) = inherited {
                let override_user = form.username.read(cx).value().trim();
                section = section.child(caption(if override_user.is_empty() {
                    format!("Default username: {user}.")
                } else {
                    format!("Username override: {override_user}.")
                }));
            }
            if inherited.is_none() {
                section = section.child(required_field("Username", form.username.clone()));
            } else {
                section = section.child(self.host_inspector_disclosure(
                    form,
                    2,
                    "Username override",
                    simple_field("Username (blank uses default)", form.username.clone()),
                    cx,
                ));
            }
        }
        section
    }

    /// Select a compatible identity from the active vault without expanding the form.
    fn render_compatible_identity_picker(
        &self,
        selected_id: Option<i64>,
        draft_gen: u64,
        caps: &shellumi_core::ProtocolCapabilities,
        cx: &mut Context<Self>,
    ) -> Div {
        let Some(form) = self
            .form
            .as_ref()
            .filter(|form| form.draft_generation == draft_gen)
        else {
            return div();
        };
        let mut compatible: Vec<_> = self
            .identities
            .iter()
            .filter(|id| caps.is_auth_method_compatible(&id.auth_method))
            .collect();
        compatible.sort_by_cached_key(|identity| identity.name.to_lowercase());
        let expanded = form.identity_picker_open;
        let search = form.identity_search.clone();
        let query = search.read(cx).value().trim().to_lowercase();
        let selected_label = compatible
            .iter()
            .find(|identity| Some(identity.id) == selected_id)
            .map(|identity| identity.name.clone())
            .unwrap_or_else(|| "Select an identity…".into());
        let trigger = combo_box_trigger("host-inspector-identity-picker", selected_label, expanded)
            .on_click(cx.listener(move |app, _, window, cx| {
                if let Some(form) = app
                    .form
                    .as_mut()
                    .filter(|f| f.draft_generation == draft_gen)
                {
                    form.identity_picker_open = !form.identity_picker_open;
                    form.protocol_picker_open = false;
                    form.auth_source_picker_open = false;
                    if form.identity_picker_open {
                        form.identity_search
                            .update(cx, |input, cx| input.set_value("", cx));
                        form.identity_search.focus_handle(cx).focus(window);
                    }
                    cx.notify();
                }
            }));
        let menu = expanded.then(|| {
            let mut list = div().id("host-identity-options").child(search);
            let filtered = compatible
                .into_iter()
                .filter(|identity| {
                    query.is_empty()
                        || identity.name.to_lowercase().contains(&query)
                        || identity.username.to_lowercase().contains(&query)
                })
                .collect::<Vec<_>>();
            if filtered.is_empty() {
                list = list.child(caption("No matching compatible identities."));
            }
            for identity in filtered {
                let id = identity.id;
                list = list.child(
                    combo_box_option(
                        ("host-id-opt", id as u64),
                        format!(
                            "{} · {} ({})",
                            identity.name, identity.username, identity.auth_method
                        ),
                        selected_id == Some(id),
                    )
                    .on_click(cx.listener(move |app, _, _, cx| {
                        if let Some(form) = app.form.as_mut() {
                            if form.draft_generation != draft_gen {
                                return;
                            }
                            form.identity_picker_open = false;
                        } else {
                            return;
                        }
                        app.apply_host_edit(
                            draft_gen,
                            crate::HostEditEvent::SelectIdentity(Some(id)),
                            cx,
                        );
                    })),
                );
            }
            list.child(
                combo_box_option("host-create-identity-inline", "Create identity…", false)
                    .on_click(cx.listener(move |app, _, _, cx| {
                        app.apply_host_edit(
                            draft_gen,
                            crate::HostEditEvent::SetAuthSource(
                                crate::HostAuthSourceKind::EnterCredentials,
                            ),
                            cx,
                        );
                        app.apply_host_edit(
                            draft_gen,
                            crate::HostEditEvent::SetPersistence(
                                crate::HostPersistenceChoice::SaveAsIdentity,
                            ),
                            cx,
                        );
                    })),
            )
        });
        required_field(
            "Identity",
            combo_box(trigger, menu, self.host_combo_width()),
        )
    }

    fn render_rd_options(&self, form: &crate::HostForm, cx: &mut Context<Self>) -> Div {
        let draft_gen = form.draft_generation;
        let proto = form.protocol;
        let color_depth = form.rd_color_depth;
        let view_only = form.rd_view_only;
        let tls_strict = form.rd_tls_strict;
        let enable_audio = form.rd_enable_audio;
        let enable_microphone = form.rd_enable_microphone;
        let mut depth_row = div().flex().gap_1p5();
        for depth in [16u8, 24, 32] {
            let is_sel = color_depth == depth;
            depth_row = depth_row.child(
                div()
                    .id(("rd-depth-opt", depth as usize))
                    .px_2p5()
                    .py_1()
                    .rounded_md()
                    .text_xs()
                    .bg(if is_sel {
                        accent_blue()
                    } else {
                        rgb(MacTheme::INPUT_BG)
                    })
                    .text_color(if is_sel {
                        rgb(0xffffff)
                    } else {
                        text_secondary()
                    })
                    .cursor_pointer()
                    .on_click(cx.listener(move |app, _, _, cx| {
                        app.apply_host_edit(
                            draft_gen,
                            crate::HostEditEvent::SetRdColorDepth(depth),
                            cx,
                        );
                    }))
                    .child(format!("{depth}-bit")),
            );
        }

        let mut container = div()
            .flex()
            .flex_col()
            .gap_2()
            .child(
                div()
                    .flex()
                    .flex_col()
                    .gap_1()
                    .child(
                        div()
                            .text_xs()
                            .text_color(text_secondary())
                            .child("Color Depth"),
                    )
                    .child(depth_row),
            )
            .child(
                crate::ui::components::toggle_switch(
                    "rd-view-only-toggle",
                    view_only,
                    self.desktop.preferences.animations_enabled,
                    "View Only",
                )
                .cursor_pointer()
                .on_click(cx.listener(move |app, _, _, cx| {
                    app.apply_host_edit(draft_gen, crate::HostEditEvent::ToggleRdViewOnly, cx);
                })),
            );

        if proto == ConnectionProtocol::Rdp {
            container = container
                .child(
                    crate::ui::components::toggle_switch(
                        "rd-tls-strict-toggle",
                        tls_strict,
                        false,
                        "Strict TLS / NLA Verification",
                    )
                    .cursor_pointer()
                    .on_click(cx.listener(move |app, _, _, cx| {
                        app.apply_host_edit(draft_gen, crate::HostEditEvent::ToggleRdTlsStrict, cx);
                    })),
                )
                .child(
                    crate::ui::components::toggle_switch(
                        "rd-audio-toggle",
                        enable_audio,
                        self.desktop.preferences.animations_enabled,
                        "Audio Redirection",
                    )
                    .cursor_pointer()
                    .on_click(cx.listener(move |app, _, _, cx| {
                        app.apply_host_edit(draft_gen, crate::HostEditEvent::ToggleRdAudio, cx);
                    })),
                )
                .child(
                    crate::ui::components::toggle_switch(
                        "rd-mic-toggle",
                        enable_microphone,
                        self.desktop.preferences.animations_enabled,
                        "Microphone Redirection",
                    )
                    .cursor_pointer()
                    .on_click(cx.listener(move |app, _, _, cx| {
                        app.apply_host_edit(
                            draft_gen,
                            crate::HostEditEvent::ToggleRdMicrophone,
                            cx,
                        );
                    })),
                );
        }

        container
    }

    fn render_serial_device_picker(&self, form: &crate::HostForm, cx: &mut Context<Self>) -> Div {
        let generation = form.draft_generation;
        let selected = form.hostname.read(cx).value().trim().to_owned();
        let trigger = combo_box_trigger(
            "serial-device-picker",
            if form.serial_scan_pending {
                "Scanning for serial devices…"
            } else {
                "Detected serial devices"
            },
            form.serial_picker_open,
        )
        .on_click(cx.listener(move |app, _, _, cx| {
            let Some(form) = app.form.as_mut().filter(|form| {
                form.draft_generation == generation && form.protocol == ConnectionProtocol::Serial
            }) else {
                return;
            };
            if form.serial_picker_open || form.serial_ports.is_some() || form.serial_scan_pending {
                form.serial_picker_open = !form.serial_picker_open;
                cx.notify();
            } else {
                app.refresh_serial_devices(generation, cx);
            }
        }));
        let menu = form.serial_picker_open.then(|| {
            let mut list = div().id("serial-device-options");
            if form.serial_scan_pending {
                list = list.child(inline_notice(None, "Looking for local serial devices…", false));
            } else if let Some(ports) = form.serial_ports.as_ref().filter(|ports| !ports.is_empty()) {
                for (idx, port) in ports.iter().enumerate() {
                    let port = port.clone();
                    list = list.child(
                        combo_box_option(("serial-device-option", idx), port.clone(), port == selected)
                            .on_click(cx.listener(move |app, _, _, cx| {
                                app.apply_host_edit(generation, crate::HostEditEvent::SelectSerialPort(port.clone()), cx);
                            })),
                    );
                }
            } else {
                list = list.child(inline_notice(
                    None, "No local serial devices found. Plug in an adapter or enter the device path manually.", false,
                ));
            }
            if !form.serial_scan_pending {
                list = list.child(
                    AppButton::with_icon("serial-device-refresh", "Refresh devices", ButtonVariant::Ghost, ActionIcon::Refresh)
                        .on_click(cx.listener(move |app, _, _, cx| app.refresh_serial_devices(generation, cx))),
                );
            }
            list
        });
        div()
            .flex()
            .flex_col()
            .gap_2()
            .child(required_field("Serial Device Path", form.hostname.clone()))
            .child(combo_box(trigger, menu, self.host_combo_width()))
    }

    fn render_serial_options(
        &self,
        draft_gen: u64,
        data_bits: u8,
        parity: shellumi_core::SerialParity,
        stop_bits: shellumi_core::SerialStopBits,
        flow_control: shellumi_core::SerialFlowControl,
        cx: &mut Context<Self>,
    ) -> Div {
        let mut bits_row = div().flex().gap_1p5();
        for bits in [5u8, 6, 7, 8] {
            let is_sel = data_bits == bits;
            bits_row = bits_row.child(
                div()
                    .id(("serial-bits", bits as usize))
                    .px_2()
                    .py_1()
                    .rounded_md()
                    .text_xs()
                    .bg(if is_sel {
                        accent_blue()
                    } else {
                        rgb(MacTheme::INPUT_BG)
                    })
                    .text_color(if is_sel {
                        rgb(0xffffff)
                    } else {
                        text_secondary()
                    })
                    .cursor_pointer()
                    .on_click(cx.listener(move |app, _, _, cx| {
                        app.apply_host_edit(
                            draft_gen,
                            crate::HostEditEvent::SetSerialDataBits(bits),
                            cx,
                        );
                    }))
                    .child(format!("{bits}")),
            );
        }

        let mut parity_row = div().flex().gap_1p5();
        for (idx, (p, label)) in [
            (shellumi_core::SerialParity::None, "None"),
            (shellumi_core::SerialParity::Even, "Even"),
            (shellumi_core::SerialParity::Odd, "Odd"),
        ]
        .into_iter()
        .enumerate()
        {
            let is_sel = parity == p;
            parity_row = parity_row.child(
                div()
                    .id(("serial-parity", idx))
                    .px_2()
                    .py_1()
                    .rounded_md()
                    .text_xs()
                    .bg(if is_sel {
                        accent_blue()
                    } else {
                        rgb(MacTheme::INPUT_BG)
                    })
                    .text_color(if is_sel {
                        rgb(0xffffff)
                    } else {
                        text_secondary()
                    })
                    .cursor_pointer()
                    .on_click(cx.listener(move |app, _, _, cx| {
                        app.apply_host_edit(
                            draft_gen,
                            crate::HostEditEvent::SetSerialParity(p),
                            cx,
                        );
                    }))
                    .child(label),
            );
        }

        let mut stop_row = div().flex().gap_1p5();
        for (idx, (s, label)) in [
            (shellumi_core::SerialStopBits::One, "1"),
            (shellumi_core::SerialStopBits::Two, "2"),
        ]
        .into_iter()
        .enumerate()
        {
            let is_sel = stop_bits == s;
            stop_row = stop_row.child(
                div()
                    .id(("serial-stop", idx))
                    .px_2()
                    .py_1()
                    .rounded_md()
                    .text_xs()
                    .bg(if is_sel {
                        accent_blue()
                    } else {
                        rgb(MacTheme::INPUT_BG)
                    })
                    .text_color(if is_sel {
                        rgb(0xffffff)
                    } else {
                        text_secondary()
                    })
                    .cursor_pointer()
                    .on_click(cx.listener(move |app, _, _, cx| {
                        app.apply_host_edit(
                            draft_gen,
                            crate::HostEditEvent::SetSerialStopBits(s),
                            cx,
                        );
                    }))
                    .child(label),
            );
        }

        let mut flow_row = div().flex().gap_1p5();
        for (idx, (f, label)) in [
            (shellumi_core::SerialFlowControl::None, "None"),
            (shellumi_core::SerialFlowControl::Software, "XON/XOFF"),
            (shellumi_core::SerialFlowControl::Hardware, "RTS/CTS"),
        ]
        .into_iter()
        .enumerate()
        {
            let is_sel = flow_control == f;
            flow_row = flow_row.child(
                div()
                    .id(("serial-flow", idx))
                    .px_2()
                    .py_1()
                    .rounded_md()
                    .text_xs()
                    .bg(if is_sel {
                        accent_blue()
                    } else {
                        rgb(MacTheme::INPUT_BG)
                    })
                    .text_color(if is_sel {
                        rgb(0xffffff)
                    } else {
                        text_secondary()
                    })
                    .cursor_pointer()
                    .on_click(cx.listener(move |app, _, _, cx| {
                        app.apply_host_edit(
                            draft_gen,
                            crate::HostEditEvent::SetSerialFlowControl(f),
                            cx,
                        );
                    }))
                    .child(label),
            );
        }

        div()
            .flex()
            .flex_col()
            .gap_2()
            .child(
                div()
                    .text_xs()
                    .text_color(text_secondary())
                    .child("Data Bits"),
            )
            .child(bits_row)
            .child(div().text_xs().text_color(text_secondary()).child("Parity"))
            .child(parity_row)
            .child(
                div()
                    .text_xs()
                    .text_color(text_secondary())
                    .child("Stop Bits"),
            )
            .child(stop_row)
            .child(
                div()
                    .text_xs()
                    .text_color(text_secondary())
                    .child("Flow Control"),
            )
            .child(flow_row)
    }

    /// Helper to render a labeled detail row.
    pub(crate) fn render_detail_row(&self, label: &str, value: String) -> Div {
        div()
            .flex()
            .items_start()
            .justify_between()
            .gap_2()
            .py_1()
            .child(
                div()
                    .flex_shrink_0()
                    .text_xs()
                    .text_color(text_secondary())
                    .child(label.to_string()),
            )
            .child(
                div()
                    .min_w_0()
                    .text_xs()
                    .font_weight(FontWeight::MEDIUM)
                    .text_color(text_primary())
                    .child(value),
            )
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ui::inspector::coordinator::InspectorCoordinator;

    #[test]
    fn test_ins_003_open_group_then_host_transitions_inspector() {
        let mut coord = InspectorCoordinator::new();

        // 1. Open group inspector
        assert!(coord.open(
            "vault-1",
            InspectorTarget::Group(Some("web-servers".into())),
            InspectorMode::View,
            None
        ));
        assert_eq!(
            coord.active().unwrap().target,
            InspectorTarget::Group(Some("web-servers".into()))
        );
        assert!(coord.is_open());

        // 2. Open host inspector -> host replaces group; only 1 inspector remains!
        assert!(coord.open(
            "vault-1",
            InspectorTarget::Host(Some(42)),
            InspectorMode::View,
            None
        ));
        assert_eq!(
            coord.active().unwrap().target,
            InspectorTarget::Host(Some(42))
        );
        assert!(coord.is_open());
    }

    #[test]
    fn test_ins_004_host_crud_and_modes() {
        let mut coord = InspectorCoordinator::new();

        // View mode
        assert!(coord.open(
            "v1",
            InspectorTarget::Host(Some(10)),
            InspectorMode::View,
            None
        ));
        assert_eq!(coord.active().unwrap().mode, InspectorMode::View);

        // Edit mode
        coord.set_mode(InspectorMode::Edit);
        assert_eq!(coord.active().unwrap().mode, InspectorMode::Edit);

        // Create mode
        assert!(coord.open(
            "v1",
            InspectorTarget::Host(None),
            InspectorMode::Create,
            None
        ));
        assert_eq!(coord.active().unwrap().target, InspectorTarget::Host(None));
        assert_eq!(coord.active().unwrap().mode, InspectorMode::Create);
    }

    #[test]
    fn test_ins_005_group_crud_and_modes() {
        let mut coord = InspectorCoordinator::new();

        // View mode
        assert!(coord.open(
            "v1",
            InspectorTarget::Group(Some("database".into())),
            InspectorMode::View,
            None
        ));
        assert_eq!(coord.active().unwrap().mode, InspectorMode::View);

        // Edit mode
        coord.set_mode(InspectorMode::Edit);
        assert_eq!(coord.active().unwrap().mode, InspectorMode::Edit);

        // Create mode
        assert!(coord.open(
            "v1",
            InspectorTarget::Group(None),
            InspectorMode::Create,
            None
        ));
        assert_eq!(coord.active().unwrap().target, InspectorTarget::Group(None));
        assert_eq!(coord.active().unwrap().mode, InspectorMode::Create);
    }

    #[test]
    fn test_ui_01_at_most_one_inspector_active() {
        let mut coord = InspectorCoordinator::new();
        assert!(!coord.is_open());

        coord.open(
            "v1",
            InspectorTarget::Host(Some(1)),
            InspectorMode::View,
            None,
        );
        assert!(coord.is_open());

        coord.open(
            "v1",
            InspectorTarget::Group(Some("backend".into())),
            InspectorMode::View,
            None,
        );
        assert!(coord.is_open());
        assert_eq!(
            coord.active().unwrap().target,
            InspectorTarget::Group(Some("backend".into()))
        );

        // Closing clears inspector completely
        coord.close();
        assert!(!coord.is_open());
        assert!(coord.active().is_none());
    }

    #[test]
    fn test_ui_02_layout_calculates_single_inspector_deduction() {
        // Standard laptop 1280x800 with 184px sidebar
        let layout_closed = layout::calculate_layout(1280.0, 184.0, false, None);
        assert_eq!(layout_closed.inspector_width, 0.0);
        assert_eq!(layout_closed.primary_content_width, 1096.0);

        // Standard laptop with inspector open: deducts 400px inspector once!
        let layout_open = layout::calculate_layout(1280.0, 184.0, true, None);
        assert_eq!(layout_open.inspector_width, 400.0);
        assert_eq!(layout_open.primary_content_width, 696.0);
        assert!(layout_open.primary_content_width >= layout::MIN_PRIMARY_CONTENT_WIDTH);
    }
}
