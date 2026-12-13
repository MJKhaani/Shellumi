//! Hosts actions.
use super::*;
use crate::winrm_host_options::{winrm_port_is_custom, WinRmHostOptions, WinRmTlsException};
use shellumi_core::winrm::{WinRmEndpoint, WinRmTransport};

// Existing OS-managed credentials remain usable, but the host editor never
// silently writes a new password/passphrase to the OS credential store.
#[allow(clippy::too_many_arguments)]
fn host_credential_save_plan(
    source: HostAuthSourceKind,
    requested: HostPersistenceChoice,
    kind: shellumi_core::CredentialKind,
    supports_direct_password: bool,
    saved_vault_password: bool,
    saved_device_password: bool,
    saved_device_passphrase: bool,
    entered_password: bool,
    entered_passphrase: bool,
    has_key_path: bool,
) -> Result<HostPersistenceChoice, &'static str> {
    use shellumi_core::CredentialKind as Kind;
    use HostPersistenceChoice as Save;
    if source != HostAuthSourceKind::EnterCredentials {
        return Ok(Save::SessionOnly);
    }
    if requested == Save::SaveAsIdentity {
        return Ok(Save::SaveAsIdentity);
    }
    if kind == Kind::SshKey {
        if entered_passphrase {
            return Err("Use a reusable identity to save a key passphrase, or leave it blank to be prompted.");
        }
        return Ok(if has_key_path || saved_device_passphrase {
            Save::SaveForThisHost
        } else {
            Save::SessionOnly
        });
    }
    if matches!(
        kind,
        Kind::Password | Kind::RdpPassword | Kind::VncPassword | Kind::VncUsernamePassword
    ) {
        if entered_password {
            return if supports_direct_password {
                Ok(Save::SaveInLocalVault)
            } else {
                Err("This protocol or vault cannot save a host password directly. Use a reusable identity or choose Ask when connecting.")
            };
        }
        if saved_vault_password {
            return Ok(Save::SaveInLocalVault);
        }
        if saved_device_password {
            return Ok(Save::SaveForThisHost);
        }
    }
    Ok(Save::SessionOnly)
}

#[cfg(test)]
#[test]
fn host_password_plan_follows_active_vault_without_keychain_fallback() {
    use shellumi_core::CredentialKind::Password;
    use HostPersistenceChoice as Save;
    let plan = |requested, supported, saved_vault, saved_device, entered| {
        host_credential_save_plan(
            HostAuthSourceKind::EnterCredentials,
            requested,
            Password,
            supported,
            saved_vault,
            saved_device,
            false,
            entered,
            false,
            false,
        )
    };
    assert_eq!(
        plan(Save::SessionOnly, true, false, false, true),
        Ok(Save::SaveInLocalVault)
    );
    assert!(plan(Save::SaveForThisHost, false, false, true, true).is_err());
    assert_eq!(
        plan(Save::SaveForThisHost, true, false, true, false),
        Ok(Save::SaveForThisHost)
    );
    assert_eq!(
        plan(Save::SaveInLocalVault, true, true, false, false),
        Ok(Save::SaveInLocalVault)
    );
    assert_eq!(
        plan(Save::SaveAsIdentity, false, false, false, true),
        Ok(Save::SaveAsIdentity)
    );
}

impl Shellumi {
    fn match_host_group(&self, query: &str) -> Option<&shellumi_core::HostGroup> {
        crate::hosts_view::resolve_host_group(&self.desktop.groups, query)
            .ok()
            .flatten()
    }

    fn host_group_defaults(&self, name: &str) -> Option<shellumi_core::HostGroup> {
        let groups = &self.desktop.groups;
        let current = groups.iter().find(|g| g.name == name)?;
        let mut effective = current.clone();
        let mut parent = current.parent_group.as_deref();
        for _ in 0..64 {
            let Some(name) = parent else {
                return Some(effective);
            };
            let group = groups.iter().find(|g| g.name == name)?;
            effective.inherit_from(group);
            parent = group.parent_group.as_deref();
        }
        None
    }

    pub(crate) fn host_group_identity(
        &self,
        form: &crate::HostForm,
        cx: &gpui::App,
    ) -> Option<&shellumi_storage::SavedIdentity> {
        let caps = shellumi_core::ProtocolCapabilities::for_protocol(form.protocol);
        if !caps.allows_group_inheritance {
            return None;
        }
        let group = self.match_host_group(form.group.read(cx).value().trim())?;
        let id = self
            .host_group_defaults(&group.name)?
            .identity_for_protocol(form.protocol)?;
        self.identities
            .iter()
            .find(|i| i.id == id && caps.is_auth_method_compatible(&i.auth_method))
    }

    pub(crate) fn effective_host_auth_source(
        &self,
        form: &crate::HostForm,
        cx: &gpui::App,
    ) -> HostAuthSourceKind {
        if !form.auth_source_explicit && self.host_group_identity(form, cx).is_some() {
            HostAuthSourceKind::InheritGroup
        } else {
            form.auth_source_kind
        }
    }

    pub(crate) fn host_inherited_username(
        &self,
        form: &crate::HostForm,
        cx: &gpui::App,
    ) -> Option<&str> {
        let caps = shellumi_core::ProtocolCapabilities::for_protocol(form.protocol);
        let source = self.effective_host_auth_source(form, cx);
        let from_identity = match source {
            HostAuthSourceKind::InheritGroup => self.host_group_identity(form, cx),
            HostAuthSourceKind::ExistingIdentity => self.identities.iter().find(|i| {
                Some(i.id) == form.identity_id && caps.is_auth_method_compatible(&i.auth_method)
            }),
            _ => None,
        }
        .map(|i| i.username.trim())
        .filter(|u| !matches!(*u, "" | "-"));
        from_identity.or_else(|| {
            if !matches!(
                source,
                HostAuthSourceKind::InheritGroup | HostAuthSourceKind::AskOnConnect
            ) || !matches!(
                form.protocol,
                ConnectionProtocol::Ssh | ConnectionProtocol::Mosh
            ) {
                return None;
            }
            let mut group = self.match_host_group(form.group.read(cx).value().trim());
            for _ in 0..64 {
                let current = group?;
                if let Some(username) = current.default_username.as_deref() {
                    return Some(username);
                }
                group = current
                    .parent_group
                    .as_deref()
                    .and_then(|parent| self.desktop.groups.iter().find(|g| g.name == parent));
            }
            None
        })
    }

    pub(crate) fn edit_host(&mut self, host: Option<&SavedHost>, cx: &mut Context<Self>) {
        if self.saving {
            return;
        }
        let (
            id,
            name,
            hostname,
            username,
            port,
            group,
            tags,
            jump_host,
            startup_snip,
            protocol,
            protocol_config,
        ) = match host {
            Some(host) => (
                Some(host.id),
                host.name.clone(),
                host.destination.host().to_owned(),
                if host.destination.username() == shellumi_core::group::INHERITED_USERNAME
                    || (host.is_vnc() && host.destination.username() == "-")
                {
                    String::new()
                } else {
                    host.destination.username().to_owned()
                },
                host.destination.port().to_string(),
                host.group_name.clone().unwrap_or_default(),
                host.tags.join(", "),
                host.jump_host.clone().unwrap_or_default(),
                host.startup_snippet_id
                    .map(|s| s.to_string())
                    .unwrap_or_default(),
                host.protocol(),
                host.protocol_config.clone(),
            ),
            None => (
                None,
                String::new(),
                String::new(),
                String::new(),
                "22".into(),
                String::new(),
                String::new(),
                String::new(),
                String::new(),
                ConnectionProtocol::Ssh,
                None,
            ),
        };

        let (
            rd_domain,
            rd_width,
            rd_height,
            rd_color_depth,
            rd_view_only,
            rd_tls_strict,
            rd_enable_audio,
            rd_enable_microphone,
        ) = match host {
            Some(h) if h.is_vnc() => {
                let cfg = h.vnc_config().unwrap_or_default();
                (
                    String::new(),
                    cfg.width.to_string(),
                    cfg.height.to_string(),
                    cfg.color_depth,
                    cfg.view_only,
                    true,
                    false,
                    false,
                )
            }
            Some(h) if h.is_rdp() => {
                let cfg = h.rdp_config().unwrap_or_default();
                (
                    cfg.domain.unwrap_or_default(),
                    cfg.screen_width.to_string(),
                    cfg.screen_height.to_string(),
                    cfg.color_depth,
                    cfg.view_only,
                    cfg.tls_strict,
                    cfg.enable_audio,
                    cfg.enable_microphone,
                )
            }
            _ => (
                String::new(),
                "1920".into(),
                "1080".into(),
                32,
                false,
                true,
                false,
                false,
            ),
        };

        let (serial_cfg, invalid_serial_profile) = if protocol == ConnectionProtocol::Serial {
            match SerialConfig::from_saved_config(protocol_config.as_deref(), &hostname) {
                Ok(config) => (config, false),
                Err(_) => {
                    tracing::warn!(host_id = ?id, "Serial profile needs repair before saving");
                    (SerialConfig::default(), true)
                }
            }
        } else {
            (SerialConfig::default(), false)
        };
        let serial_baud = if invalid_serial_profile {
            String::new()
        } else {
            serial_cfg.baud_rate.to_string()
        };
        let persisted = crate::PersistedHostAuth::from_host(
            protocol,
            host.and_then(|h| h.identity_id),
            protocol_config.as_deref(),
        );
        let caps = shellumi_core::ProtocolCapabilities::for_protocol(protocol);
        let identity_id = host.and_then(|host| host.identity_id);
        let auth_source_kind = persisted.auth_source_kind;
        let credential_kind = persisted.credential_kind;
        let persistence_choice = persisted.persistence_choice;
        let has_host_secret = persisted.has_host_secret;
        let host_secret_ref = persisted.host_secret_ref;
        let host_passphrase_ref = persisted.host_passphrase_ref;
        let has_host_passphrase = persisted.has_host_passphrase;
        let initial_key_path = persisted.host_key_path.unwrap_or_default();

        let draft_generation = self
            .form
            .as_ref()
            .map(|f| f.draft_generation.wrapping_add(1))
            .unwrap_or(1);
        let winrm_options = if protocol == ConnectionProtocol::WinRm {
            WinRmHostOptions::from_config(protocol_config.as_deref())
        } else {
            WinRmHostOptions::default()
        };
        let default_port = if protocol == ConnectionProtocol::WinRm {
            Some(winrm_options.transport.default_port())
        } else {
            caps.default_port
        };
        let port_is_manual =
            host.is_some() && default_port.is_some_and(|dp| port.trim().parse::<u16>() != Ok(dp));

        let winrm_tls_exception = if host.is_some_and(|host| {
            winrm_options
                .allows_tls_exception(host.destination.host(), host.destination.port().get())
        }) {
            winrm_options.tls_exception
        } else {
            None
        };

        let identity_search = cx.new(|cx| TextInput::new(cx, "", "Search vault identities"));
        cx.observe(&identity_search, |app, field, cx| {
            if app
                .form
                .as_ref()
                .is_some_and(|form| form.identity_search == field)
            {
                cx.notify();
            }
        })
        .detach();
        let form = HostForm {
            draft_generation,
            active_category: HostEditorCategory::General,
            inspector_expanded: [false, false, host.is_none(), false, false],
            protocol_picker_open: false,
            identity_picker_open: false,
            identity_search,
            auth_source_picker_open: false,
            group_picker_open: false,
            group_highlight: None,
            group_focus_subscriptions: None,
            auth_source_explicit: host.is_some(),
            host_logo: crate::host_logo::manual_logo(protocol_config.as_deref()),
            host_logo_picker_open: false,
            identity_id,
            id,
            name: cx.new(|cx| TextInput::new(cx, &name, "Display name")),
            hostname: cx.new(|cx| TextInput::new(cx, &hostname, "Hostname or IP")),
            username: cx.new(|cx| TextInput::new(cx, &username, "Username")),
            port: cx.new(|cx| TextInput::new(cx, &port, "22")),
            port_is_manual,
            group: cx.new(|cx| TextInput::new(cx, &group, "Group (e.g. Production)")),
            tags: cx
                .new(|cx| TextInput::new(cx, &tags, "Tags (comma-separated, e.g. web, us-east)")),
            jump_host: cx
                .new(|cx| TextInput::new(cx, &jump_host, "Jump host (e.g. jump.corp:2222)")),
            startup_snippet: cx
                .new(|cx| TextInput::new(cx, &startup_snip, "Startup snippet ID (optional)")),
            protocol,
            protocol_config,
            winrm_transport: winrm_options.transport,
            winrm_tls_exception,
            auth_source_kind,
            credential_kind,
            persistence_choice,
            auth_password: cx.new(|cx| {
                TextInput::new(
                    cx,
                    "",
                    if has_host_secret {
                        "Credential configured (enter to replace)"
                    } else {
                        "Password…"
                    },
                )
                .masked()
            }),
            auth_key_path: cx.new(|cx| {
                TextInput::new(cx, &initial_key_path, "Key path (e.g. ~/.ssh/id_ed25519)")
                    .with_trailing_action()
            }),
            auth_passphrase: cx.new(|cx| {
                TextInput::new(
                    cx,
                    "",
                    if has_host_passphrase {
                        "Passphrase configured (enter to replace)"
                    } else {
                        "Key passphrase (optional)"
                    },
                )
                .masked()
            }),
            new_identity_name: cx.new(|cx| TextInput::new(cx, "", "New identity name")),
            new_identity_tags: cx.new(|cx| TextInput::new(cx, "", "Tags (comma-separated)")),
            secret_update_action: shellumi_core::SecretUpdateAction::Keep,
            passphrase_update_action: shellumi_core::SecretUpdateAction::Keep,
            host_secret_ref,
            host_passphrase_ref,
            has_host_passphrase,
            rd_domain: cx.new(|cx| TextInput::new(cx, &rd_domain, "Domain (optional)")),
            rd_width: cx.new(|cx| TextInput::new(cx, &rd_width, "1920")),
            rd_height: cx.new(|cx| TextInput::new(cx, &rd_height, "1080")),
            rd_color_depth,
            rd_view_only,
            rd_tls_strict,
            rd_enable_audio,
            rd_enable_microphone,
            serial_baud: cx.new(|cx| TextInput::new(cx, &serial_baud, "9600")),
            serial_ports: None,
            serial_picker_open: false,
            serial_scan_pending: false,
            invalid_serial_profile,
            serial_data_bits: serial_cfg.data_bits.as_u8(),
            serial_parity: serial_cfg.parity,
            serial_stop_bits: serial_cfg.stop_bits,
            serial_flow_control: serial_cfg.flow_control,
        };

        self.observe_inspector_inputs(
            [
                &form.name,
                &form.username,
                &form.tags,
                &form.jump_host,
                &form.startup_snippet,
                &form.auth_password,
                &form.auth_key_path,
                &form.auth_passphrase,
                &form.new_identity_name,
                &form.new_identity_tags,
                &form.rd_domain,
                &form.rd_width,
                &form.rd_height,
                &form.serial_baud,
            ],
            cx,
        );
        self.observe_inspector_input(&form.hostname, cx, |app, _, cx| {
            if let Some(form) = app.form.as_mut() {
                form.winrm_tls_exception_clear_if_stale(cx);
            }
        });
        self.observe_inspector_input(&form.port, cx, |app, field, cx| {
            if let Some(form) = app.form.as_mut() {
                let value = field.read(cx).value().trim();
                let default = if form.protocol == ConnectionProtocol::WinRm {
                    Some(form.winrm_transport.default_port())
                } else {
                    shellumi_core::ProtocolCapabilities::for_protocol(form.protocol).default_port
                };
                form.port_is_manual = !value.is_empty() && value.parse::<u16>().ok() != default;
                form.winrm_tls_exception_clear_if_stale(cx);
            }
        });
        self.observe_inspector_input(&form.group, cx, |app, _, _| {
            if let Some(form) = app.form.as_mut() {
                form.group_highlight = None;
            }
        });

        self.form = Some(form);
        self.form_error = None;
        cx.notify();
        self.load_identities(cx);
    }

    pub(crate) fn set_host_editor_category(
        &mut self,
        cat: HostEditorCategory,
        cx: &mut Context<Self>,
    ) {
        if let Some(form) = &mut self.form {
            form.active_category = cat;
            cx.notify();
        }
    }

    pub(crate) fn toggle_sidebar_collapsed(&mut self, cx: &mut Context<Self>) {
        if self.sidebar_save_pending {
            return;
        }
        let collapsed = !self.sidebar_collapsed;
        self.sidebar_collapsed = collapsed;
        self.measured_workspace_width = None;
        self.invalidate_layout();
        if let Some(database) = self.database.clone() {
            self.sidebar_save_pending = true;
            let task = cx
                .background_executor()
                .spawn(async move { crate::app_appearance::save_sidebar(&database, collapsed) });
            cx.spawn(async move |app, cx| {
                let result = task.await;
                let _ = app.update(cx, |app, cx| {
                    app.sidebar_save_pending = false;
                    if result.is_err() {
                        tracing::warn!("Could not save sidebar preference");
                        app.desktop.message = Some("Could not save sidebar preference.".into());
                    }
                    cx.notify();
                });
            })
            .detach();
        }
        cx.notify();
    }

    /// Unified mutation entry point for all non-text Host Inspector edits.
    /// Validates draft generation to reject stale callbacks and marks the coordinator dirty.
    pub(crate) fn apply_host_edit(
        &mut self,
        draft_gen: u64,
        event: HostEditEvent,
        cx: &mut Context<Self>,
    ) {
        let Some(form) = &mut self.form else {
            return;
        };
        if form.draft_generation != draft_gen {
            tracing::debug!(
                expected_gen = form.draft_generation,
                received_gen = draft_gen,
                "Rejected stale host edit event"
            );
            return;
        }
        match event {
            HostEditEvent::SetProtocol(protocol) => {
                self.set_form_protocol(protocol, cx);
                return;
            }
            HostEditEvent::SetWinRmTransport(transport) => {
                if form.protocol != ConnectionProtocol::WinRm || form.winrm_transport == transport {
                    return;
                }
                let port_is_manual = winrm_port_is_custom(
                    form.port.read(cx).value(),
                    form.winrm_transport,
                    form.port_is_manual,
                );
                form.winrm_transport = transport;
                form.winrm_tls_exception = None;
                form.port_is_manual = port_is_manual;
                if !port_is_manual {
                    form.port.update(cx, |input, cx| {
                        input.set_value(&transport.default_port().to_string(), cx);
                    });
                }
            }
            HostEditEvent::ToggleWinRmTlsException => {
                if form.protocol != ConnectionProtocol::WinRm
                    || form.winrm_transport != WinRmTransport::Https
                {
                    return;
                }
                if form.winrm_tls_exception_enabled(cx) {
                    form.winrm_tls_exception = None;
                } else {
                    let Some(exception) =
                        form.port
                            .read(cx)
                            .value()
                            .trim()
                            .parse()
                            .ok()
                            .and_then(|port| {
                                WinRmTlsException::new(form.hostname.read(cx).value(), port)
                            })
                    else {
                        self.form_error = Some(
                            "Enter a valid hostname and port before allowing a TLS exception."
                                .into(),
                        );
                        cx.notify();
                        return;
                    };
                    form.winrm_tls_exception = Some(exception);
                }
                self.form_error = None;
            }
            HostEditEvent::SelectIdentity(id) => {
                form.identity_id = id;
                if id.is_some() {
                    form.auth_source_kind = HostAuthSourceKind::ExistingIdentity;
                }
            }
            HostEditEvent::SetAuthSource(source) => {
                form.auth_source_explicit = true;
                form.auth_source_kind = source;
                form.auth_source_picker_open = false;
                if form.protocol == ConnectionProtocol::WinRm {
                    form.credential_kind = shellumi_core::CredentialKind::Password;
                }
                form.identity_picker_open = false;
                if source != HostAuthSourceKind::ExistingIdentity {
                    form.identity_id = None;
                }
            }
            HostEditEvent::SetCredentialKind(kind) => {
                if form.credential_kind != kind {
                    form.credential_kind = kind;
                    // Do not retain a transient password or passphrase after its field disappears.
                    form.auth_password
                        .update(cx, |input, cx| input.set_value("", cx));
                    form.auth_passphrase
                        .update(cx, |input, cx| input.set_value("", cx));
                }
            }
            HostEditEvent::SetPersistence(choice) => {
                form.persistence_choice = choice;
            }
            HostEditEvent::SetSecretUpdateAction(action) => {
                form.secret_update_action = action;
                if action != shellumi_core::SecretUpdateAction::Replace {
                    form.auth_password
                        .update(cx, |input, cx| input.clear_secret(cx));
                }
            }
            HostEditEvent::SetPassphraseUpdateAction(action) => {
                form.passphrase_update_action = action;
                if action != shellumi_core::SecretUpdateAction::Replace {
                    form.auth_passphrase
                        .update(cx, |input, cx| input.clear_secret(cx));
                }
            }
            HostEditEvent::SetRdColorDepth(depth) => {
                form.rd_color_depth = depth;
            }
            HostEditEvent::ToggleLegacyRsaHostKey => {
                if form.protocol != ConnectionProtocol::Ssh {
                    return;
                }
                let mut config = form
                    .protocol_config
                    .as_deref()
                    .and_then(|raw| {
                        serde_json::from_str::<serde_json::Map<String, serde_json::Value>>(raw).ok()
                    })
                    .unwrap_or_default();
                if config.get("legacy_rsa_host_key").and_then(|v| v.as_bool()) == Some(true) {
                    config.remove("legacy_rsa_host_key");
                } else {
                    config.insert("legacy_rsa_host_key".into(), serde_json::Value::Bool(true));
                }
                form.protocol_config = if config.is_empty() {
                    None
                } else {
                    serde_json::to_string(&config).ok()
                };
            }
            HostEditEvent::SetSeparateSshMonitor(enabled) => {
                if form.protocol != ConnectionProtocol::Ssh {
                    return;
                }
                let mut config = form
                    .protocol_config
                    .as_deref()
                    .and_then(|raw| {
                        serde_json::from_str::<serde_json::Map<String, serde_json::Value>>(raw).ok()
                    })
                    .unwrap_or_default();
                config.insert(
                    shellumi_core::host_logo::SEPARATE_SSH_MONITOR_KEY.into(),
                    serde_json::Value::Bool(enabled),
                );
                form.protocol_config = serde_json::to_string(&config).ok();
            }
            HostEditEvent::ToggleRdViewOnly => {
                form.rd_view_only = !form.rd_view_only;
            }
            HostEditEvent::ToggleRdTlsStrict => {
                form.rd_tls_strict = !form.rd_tls_strict;
            }
            HostEditEvent::ToggleRdAudio => {
                form.rd_enable_audio = !form.rd_enable_audio;
            }
            HostEditEvent::ToggleRdMicrophone => {
                form.rd_enable_microphone = !form.rd_enable_microphone;
            }
            HostEditEvent::SelectSerialPort(port) => {
                if form.protocol != ConnectionProtocol::Serial
                    || !form
                        .serial_ports
                        .as_ref()
                        .is_some_and(|ports| ports.contains(&port))
                {
                    return;
                }
                form.hostname
                    .update(cx, |input, cx| input.set_value(&port, cx));
                form.serial_picker_open = false;
            }
            HostEditEvent::ApplySerialConsolePreset => {
                if form.protocol != ConnectionProtocol::Serial {
                    return;
                }
                form.serial_baud
                    .update(cx, |input, cx| input.set_value("9600", cx));
                form.serial_data_bits = 8;
                form.serial_parity = shellumi_core::SerialParity::None;
                form.serial_stop_bits = shellumi_core::SerialStopBits::One;
                form.serial_flow_control = shellumi_core::SerialFlowControl::None;
            }
            HostEditEvent::SetSerialDataBits(bits) => {
                form.serial_data_bits = bits;
            }
            HostEditEvent::SetSerialParity(parity) => {
                form.serial_parity = parity;
            }
            HostEditEvent::SetSerialStopBits(stop) => {
                form.serial_stop_bits = stop;
            }
            HostEditEvent::SetSerialFlowControl(flow) => {
                form.serial_flow_control = flow;
            }
        }
        self.inspector_mark_dirty(cx);
        cx.notify();
    }

    /// Enumeration is best-effort and does not open adapters or change the draft.
    pub(crate) fn refresh_serial_devices(&mut self, draft_gen: u64, cx: &mut Context<Self>) {
        let Some(form) = self.form.as_mut().filter(|form| {
            form.draft_generation == draft_gen
                && form.protocol == ConnectionProtocol::Serial
                && !form.serial_scan_pending
        }) else {
            return;
        };
        form.serial_scan_pending = true;
        form.serial_picker_open = true;
        cx.notify();
        let task = cx
            .background_executor()
            .spawn(async { shellumi_core::discover_serial_ports() });
        cx.spawn(async move |entity, cx| {
            let ports = task.await;
            let _ = entity.update(cx, |app, cx| {
                let Some(form) = app
                    .form
                    .as_mut()
                    .filter(|form| form.draft_generation == draft_gen)
                else {
                    return;
                };
                form.serial_scan_pending = false;
                if form.protocol == ConnectionProtocol::Serial {
                    tracing::debug!(count = ports.len(), "Refreshed local serial device list");
                    form.serial_ports = Some(ports);
                }
                cx.notify();
            });
        })
        .detach();
    }

    pub(crate) fn set_form_protocol(
        &mut self,
        protocol: ConnectionProtocol,
        cx: &mut Context<Self>,
    ) {
        let Some(form) = &mut self.form else {
            return;
        };
        if form.protocol == protocol {
            return;
        }
        let old_caps = shellumi_core::ProtocolCapabilities::for_protocol(form.protocol);
        let new_caps = shellumi_core::ProtocolCapabilities::for_protocol(protocol);
        let old_default_port = if form.protocol == ConnectionProtocol::WinRm {
            Some(form.winrm_transport.default_port())
        } else {
            old_caps.default_port
        };
        form.protocol = protocol;
        form.winrm_transport = WinRmTransport::Https;
        form.winrm_tls_exception = None;
        if form.persistence_choice == HostPersistenceChoice::SaveAsIdentity {
            form.persistence_choice = HostPersistenceChoice::SessionOnly;
        }
        form.serial_picker_open = false;
        form.protocol_picker_open = false;
        form.identity_picker_open = false;

        // Clear incompatible secret inputs when switching protocols (never transfer secrets across protocols).
        form.auth_password
            .update(cx, |input, cx| input.clear_secret(cx));
        form.auth_passphrase
            .update(cx, |input, cx| input.clear_secret(cx));

        // Clear incompatible identity if it is not compatible with the new protocol.
        if let Some(id_val) = form.identity_id {
            let compatible = self
                .identities
                .iter()
                .find(|i| i.id == id_val)
                .is_some_and(|i| new_caps.is_auth_method_compatible(&i.auth_method));
            if !compatible {
                form.identity_id = None;
                if form.auth_source_kind == HostAuthSourceKind::ExistingIdentity {
                    form.auth_source_kind = if new_caps.allows_ask_on_connect {
                        HostAuthSourceKind::AskOnConnect
                    } else if new_caps.allows_no_auth {
                        HostAuthSourceKind::NoAuthentication
                    } else {
                        HostAuthSourceKind::AskOnConnect
                    };
                }
            }
        }

        if !new_caps.supports_domain {
            form.rd_domain
                .update(cx, |input, cx| input.set_value("", cx));
        }
        if !new_caps.supports_jump_host {
            form.jump_host
                .update(cx, |input, cx| input.set_value("", cx));
        }
        if !new_caps.supports_startup_snippet {
            form.startup_snippet
                .update(cx, |input, cx| input.set_value("", cx));
        }

        // Update credential kind to a valid default for the new protocol.
        if !new_caps
            .supported_credentials
            .contains(&form.credential_kind)
        {
            form.credential_kind = new_caps
                .supported_credentials
                .first()
                .copied()
                .unwrap_or(shellumi_core::CredentialKind::None);
        }

        // Replace default ports cleanly; never apply network ports to Serial/Local.
        if !new_caps.uses_network_port {
            form.port.update(cx, |input, cx| input.set_value("", cx));
            form.port_is_manual = false;
        } else {
            let cur_port = form.port.read(cx).value().trim().to_string();
            let was_old_default =
                old_default_port.is_some_and(|dp| cur_port.parse::<u16>() == Ok(dp));
            if !form.port_is_manual
                || cur_port.is_empty()
                || was_old_default
                || !old_caps.uses_network_port
            {
                let next_port = new_caps.default_port_str();
                form.port
                    .update(cx, |input, cx| input.set_value(next_port, cx));
                form.port_is_manual = false;
            }
        }

        self.inspector_mark_dirty(cx);
        cx.notify();
    }

    #[allow(dead_code)]
    pub(crate) fn set_host_rd_resolution(
        &mut self,
        width: u16,
        height: u16,
        cx: &mut Context<Self>,
    ) {
        if let Some(form) = &mut self.form {
            form.rd_width.update(cx, |input, cx| {
                input.set_value(&width.to_string(), cx);
            });
            form.rd_height.update(cx, |input, cx| {
                input.set_value(&height.to_string(), cx);
            });
            cx.notify();
        }
    }

    #[allow(dead_code)]
    pub(crate) fn set_host_rd_color_depth(&mut self, depth: u8, cx: &mut Context<Self>) {
        if let Some(form) = &mut self.form {
            form.rd_color_depth = depth;
            cx.notify();
        }
    }

    #[allow(dead_code)]
    pub(crate) fn toggle_host_rd_view_only(&mut self, cx: &mut Context<Self>) {
        if let Some(form) = &mut self.form {
            form.rd_view_only = !form.rd_view_only;
            cx.notify();
        }
    }

    #[allow(dead_code)]
    pub(crate) fn toggle_host_rd_tls_strict(&mut self, cx: &mut Context<Self>) {
        if let Some(form) = &mut self.form {
            form.rd_tls_strict = !form.rd_tls_strict;
            cx.notify();
        }
    }

    /// A UI capability hint; the storage transaction rechecks the encrypted vault and sync state.
    pub(crate) fn active_vault_supports_host_password(&self, protocol: ConnectionProtocol) -> bool {
        matches!(
            protocol,
            ConnectionProtocol::Rdp | ConnectionProtocol::Vnc | ConnectionProtocol::WinRm
        ) && self.active_vault_id == shellumi_storage::LEGACY_LOCAL_VAULT_ID
            && !self.is_active_vault_remote()
            && !matches!(&self.drive_consent, Some((id, true)) if id == &self.active_vault_id)
    }

    pub(crate) fn save_host(&mut self, cx: &mut Context<Self>) {
        if self.saving {
            return;
        }
        let Some(gen) = self.inspector_coordinator.start_save() else {
            return;
        };
        let Some(form) = &self.form else {
            return;
        };
        let active_vid = self.active_vault_id.clone();
        let name = form.name.read(cx).value().to_owned();
        let host = form.hostname.read(cx).value().to_owned();
        let username = form.username.read(cx).value().to_owned();
        let port = form.port.read(cx).value().parse::<u16>();
        let group_raw = form.group.read(cx).value().trim();
        let group = match crate::hosts_view::resolve_host_group(&self.desktop.groups, group_raw) {
            Ok(Some(group)) => Some(group.name.clone()),
            Ok(None) if group_raw.is_empty() => None,
            Ok(None) => {
                let hosts = match &self.hosts {
                    HostState::Loaded(hosts) => hosts.as_slice(),
                    _ => &[],
                };
                let wanted = crate::hosts_view::group_search_key(group_raw);
                let existing = hosts
                    .iter()
                    .filter_map(|host| host.group_name.as_deref())
                    .find(|name| crate::hosts_view::group_search_key(name) == wanted);
                Some(existing.unwrap_or(group_raw).to_owned())
            }
            Err(()) => {
                tracing::debug!("Host save requires an unambiguous group selection");
                let message = "Several groups match. Choose the group by its path.".to_owned();
                self.form_error = Some(message.clone());
                self.inspector_coordinator
                    .fail_save(&active_vid, gen, message);
                cx.notify();
                return;
            }
        };
        let auth_source_kind = self.effective_host_auth_source(form, cx);
        let tags: Vec<String> = form
            .tags
            .read(cx)
            .value()
            .split(',')
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())
            .collect();
        let jump_raw = form.jump_host.read(cx).value().trim().to_string();
        let jump_host = if jump_raw.is_empty() {
            None
        } else {
            match validate_jump_host(&jump_raw) {
                Ok(j) => Some(j),
                Err(err) => {
                    self.form_error = Some(format!("Invalid jump host: {err}"));
                    self.inspector_coordinator.fail_save(
                        &active_vid,
                        gen,
                        format!("Invalid jump host: {err}"),
                    );
                    cx.notify();
                    return;
                }
            }
        };
        let snip_raw = form.startup_snippet.read(cx).value().trim().to_string();
        let startup_snippet_id = if snip_raw.is_empty() {
            None
        } else {
            match snip_raw.parse::<i64>() {
                Ok(id) => Some(id),
                Err(_) => {
                    self.form_error =
                        Some("Startup snippet must be a numeric ID (or empty).".into());
                    self.inspector_coordinator.fail_save(
                        &active_vid,
                        gen,
                        "Startup snippet must be a numeric ID (or empty).".into(),
                    );
                    cx.notify();
                    return;
                }
            }
        };

        let proto = form.protocol;
        let caps = shellumi_core::ProtocolCapabilities::for_protocol(proto);

        // Protocol-specific validation before starting async writes
        let mut serial_config_json = None;
        let destination = if proto == ConnectionProtocol::Local {
            let local_host = if host.trim().is_empty() {
                "localhost"
            } else {
                host.trim()
            };
            let local_user = if username.trim().is_empty() {
                "local"
            } else {
                username.trim()
            };
            match SshDestination::new(local_host, local_user, 22) {
                Ok(d) => d,
                Err(error) => {
                    let msg = error.to_string();
                    self.form_error = Some(msg.clone());
                    self.inspector_coordinator.fail_save(&active_vid, gen, msg);
                    cx.notify();
                    return;
                }
            }
        } else if proto == ConnectionProtocol::Serial {
            let config = match build_serial_profile(
                &host,
                form.serial_baud.read(cx).value(),
                form.serial_data_bits,
                form.serial_parity,
                form.serial_stop_bits,
                form.serial_flow_control,
            ) {
                Ok(config) => config,
                Err(msg) => {
                    tracing::debug!("Rejected invalid serial connection settings");
                    self.form_error = Some(msg.clone());
                    self.inspector_coordinator.fail_save(&active_vid, gen, msg);
                    cx.notify();
                    return;
                }
            };
            let (endpoint, json) = config;
            serial_config_json = Some(json);
            endpoint
        } else {
            let username = if username.trim().is_empty() {
                if self.host_inherited_username(form, cx).is_some() {
                    shellumi_core::group::INHERITED_USERNAME.to_string()
                } else if proto == ConnectionProtocol::Vnc
                    && form.credential_kind != shellumi_core::CredentialKind::VncUsernamePassword
                {
                    "-".to_string()
                } else {
                    username
                }
            } else {
                username
            };
            match port
                .map_err(|_| "Enter a port between 1 and 65535.".to_owned())
                .and_then(|port| {
                    SshDestination::new(&host, &username, port).map_err(|error| error.to_string())
                }) {
                Ok(destination) => destination,
                Err(error) => {
                    self.form_error = Some(error.clone());
                    self.inspector_coordinator
                        .fail_save(&active_vid, gen, error);
                    cx.notify();
                    return;
                }
            }
        };

        if proto == ConnectionProtocol::WinRm
            && WinRmEndpoint::from_saved_host_with_transport(
                destination.host(),
                destination.port().get(),
                form.winrm_transport,
            )
            .is_err()
        {
            let msg = "Enter a WinRM hostname or IP address, not a URL.".to_owned();
            self.form_error = Some(msg.clone());
            self.inspector_coordinator.fail_save(&active_vid, gen, msg);
            cx.notify();
            return;
        }

        if name.trim().is_empty() || name.chars().any(char::is_control) {
            self.form_error = Some("Enter a display name without control characters.".into());
            self.inspector_coordinator.fail_save(
                &active_vid,
                gen,
                "Enter a display name without control characters.".into(),
            );
            cx.notify();
            return;
        }

        // Validate RDP/VNC display dimensions when applicable
        if caps.supports_display_options {
            let w_ok = form
                .rd_width
                .read(cx)
                .value()
                .trim()
                .parse::<u16>()
                .ok()
                .filter(|&w| w >= 320);
            let h_ok = form
                .rd_height
                .read(cx)
                .value()
                .trim()
                .parse::<u16>()
                .ok()
                .filter(|&h| h >= 200);
            if w_ok.is_none() || h_ok.is_none() {
                let msg = "Display resolution must be at least 320x200.".to_string();
                self.form_error = Some(msg.clone());
                self.inspector_coordinator.fail_save(&active_vid, gen, msg);
                cx.notify();
                return;
            }
        }

        // Gather authentication / credential choices
        let credential_kind = form.credential_kind;
        let secret_update_action = form.secret_update_action;
        let passphrase_update_action = form.passphrase_update_action;
        let existing_host_secret_ref = form.host_secret_ref.clone();
        let existing_vault_password = form
            .protocol_config
            .as_deref()
            .and_then(|value| serde_json::from_str::<HostAuthMetadata>(value).ok())
            .is_some_and(|metadata| metadata.vault_host_password);
        let existing_host_passphrase_ref = form.host_passphrase_ref.clone();
        // Preserve exact password/passphrase whitespace!
        let raw_password = form.auth_password.read(cx).value().to_string();
        let raw_passphrase = form.auth_passphrase.read(cx).value().to_string();
        let key_path = form.auth_key_path.read(cx).value().trim().to_string();
        use shellumi_core::{CredentialKind, SecretUpdateAction};
        let missing_replacement = auth_source_kind == HostAuthSourceKind::EnterCredentials
            && match credential_kind {
                CredentialKind::SshKey => {
                    existing_host_passphrase_ref.is_some()
                        && passphrase_update_action == SecretUpdateAction::Replace
                        && raw_passphrase.is_empty()
                }
                CredentialKind::Password
                | CredentialKind::RdpPassword
                | CredentialKind::VncPassword
                | CredentialKind::VncUsernamePassword => {
                    (existing_vault_password || existing_host_secret_ref.is_some())
                        && secret_update_action == SecretUpdateAction::Replace
                        && raw_password.is_empty()
                }
                _ => false,
            };
        if missing_replacement {
            let message = "Enter the replacement or choose Keep or Remove.".to_owned();
            self.form_error = Some(message.clone());
            self.inspector_coordinator
                .fail_save(&active_vid, gen, message);
            cx.notify();
            return;
        }
        let persistence_choice = match host_credential_save_plan(
            auth_source_kind,
            form.persistence_choice,
            credential_kind,
            self.active_vault_supports_host_password(proto),
            existing_vault_password,
            existing_host_secret_ref.is_some(),
            existing_host_passphrase_ref.is_some(),
            !raw_password.is_empty(),
            !raw_passphrase.is_empty(),
            !key_path.is_empty(),
        ) {
            Ok(choice) => choice,
            Err(message) => {
                tracing::debug!("Host credential cannot be saved directly in active vault");
                self.form_error = Some(message.into());
                self.inspector_coordinator
                    .fail_save(&active_vid, gen, message.into());
                cx.notify();
                return;
            }
        };
        let new_identity_name = form.new_identity_name.read(cx).value().trim().to_string();
        let new_identity_tags: Vec<String> = form
            .new_identity_tags
            .read(cx)
            .value()
            .split(',')
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())
            .collect();

        let mut identity_id = if auth_source_kind == HostAuthSourceKind::ExistingIdentity {
            form.identity_id
        } else {
            None
        };

        if auth_source_kind == HostAuthSourceKind::ExistingIdentity {
            let Some(sel_id) = identity_id else {
                let msg =
                    "Select an existing identity or choose another credential source.".to_string();
                self.form_error = Some(msg.clone());
                self.inspector_coordinator.fail_save(&active_vid, gen, msg);
                cx.notify();
                return;
            };
            let compatible = self
                .identities
                .iter()
                .find(|i| i.id == sel_id)
                .is_some_and(|i| caps.is_auth_method_compatible(&i.auth_method));
            if !compatible {
                let msg = "Selected identity is not compatible with this protocol.".to_string();
                self.form_error = Some(msg.clone());
                self.inspector_coordinator.fail_save(&active_vid, gen, msg);
                cx.notify();
                return;
            }
        }

        if auth_source_kind == HostAuthSourceKind::EnterCredentials
            && persistence_choice == HostPersistenceChoice::SaveAsIdentity
        {
            if new_identity_name.is_empty() || new_identity_name.chars().any(char::is_control) {
                let msg = "Enter a valid name for the new reusable identity.".to_string();
                self.form_error = Some(msg.clone());
                self.inspector_coordinator.fail_save(&active_vid, gen, msg);
                cx.notify();
                return;
            }
            if credential_kind == shellumi_core::CredentialKind::SshKey && key_path.is_empty() {
                let msg = "Enter a private key path for the SSH key identity.".to_string();
                self.form_error = Some(msg.clone());
                self.inspector_coordinator.fail_save(&active_vid, gen, msg);
                cx.notify();
                return;
            }
            if matches!(
                credential_kind,
                shellumi_core::CredentialKind::Password
                    | shellumi_core::CredentialKind::RdpPassword
                    | shellumi_core::CredentialKind::VncPassword
                    | shellumi_core::CredentialKind::VncUsernamePassword
            ) && raw_password.is_empty()
            {
                let msg = "Enter a password to save in the new identity.".to_string();
                self.form_error = Some(msg.clone());
                self.inspector_coordinator.fail_save(&active_vid, gen, msg);
                cx.notify();
                return;
            }
        }

        let Some(path) = self.active_vault_db_path() else {
            let msg = "Active vault database path is unavailable.".to_string();
            self.form_error = Some(msg.clone());
            self.inspector_coordinator.fail_save(&active_vid, gen, msg);
            cx.notify();
            return;
        };

        let mut proto_config = match proto {
            ConnectionProtocol::Vnc => {
                let mut cfg = form
                    .protocol_config
                    .as_deref()
                    .and_then(|c| serde_json::from_str::<shellumi_core::VncConfig>(c).ok())
                    .unwrap_or_else(|| {
                        shellumi_core::VncConfig::new(destination.host(), destination.port().get())
                            .unwrap_or_default()
                    });
                cfg.host = destination.host().to_string();
                cfg.port = destination.port().get();
                cfg.view_only = form.rd_view_only;
                cfg.color_depth = form.rd_color_depth;
                if let Ok(w) = form.rd_width.read(cx).value().trim().parse::<u16>() {
                    cfg.width = w;
                }
                if let Ok(h) = form.rd_height.read(cx).value().trim().parse::<u16>() {
                    cfg.height = h;
                }
                serde_json::to_string(&cfg).ok()
            }
            ConnectionProtocol::Rdp => {
                let mut cfg = form
                    .protocol_config
                    .as_deref()
                    .and_then(|c| serde_json::from_str::<shellumi_core::RdpConfig>(c).ok())
                    .unwrap_or_else(|| {
                        shellumi_core::RdpConfig::new(destination.host(), destination.port().get())
                            .unwrap_or_default()
                    });
                cfg.host = destination.host().to_string();
                cfg.port = destination.port().get();
                cfg.username = if destination.username() == shellumi_core::group::INHERITED_USERNAME
                {
                    None
                } else {
                    Some(destination.username().to_string())
                };
                let dom = form.rd_domain.read(cx).value().trim().to_string();
                cfg.domain = if dom.is_empty() { None } else { Some(dom) };
                if let Ok(w) = form.rd_width.read(cx).value().trim().parse::<u16>() {
                    cfg.screen_width = w;
                }
                if let Ok(h) = form.rd_height.read(cx).value().trim().parse::<u16>() {
                    cfg.screen_height = h;
                }
                cfg.color_depth = form.rd_color_depth;
                cfg.view_only = form.rd_view_only;
                cfg.tls_strict = form.rd_tls_strict;
                cfg.enable_audio = form.rd_enable_audio;
                cfg.enable_microphone = form.rd_enable_microphone;
                serde_json::to_string(&cfg).ok()
            }
            ConnectionProtocol::WinRm => WinRmHostOptions::write(
                form.protocol_config.as_deref(),
                form.winrm_transport,
                form.winrm_tls_exception.as_ref(),
                destination.host(),
                destination.port().get(),
            ),
            ConnectionProtocol::Serial => serial_config_json,
            _ => form.protocol_config.clone(),
        };

        let host_logo = form.host_logo;
        let discovered_host_logo =
            crate::host_logo::discovered_logo(form.protocol_config.as_deref());
        let id = form.id;
        self.saving = true;
        self.form_error = None;
        let active_vault_id = self.active_vault_id.clone();
        let active_vault_id_task = active_vault_id.clone();
        let is_remote = self.is_active_vault_remote();
        let vault_key = self.active_vault_key();
        let wants_new_identity = auth_source_kind == HostAuthSourceKind::EnterCredentials
            && persistence_choice == HostPersistenceChoice::SaveAsIdentity;
        let wants_host_secret = auth_source_kind == HostAuthSourceKind::EnterCredentials
            && matches!(
                persistence_choice,
                HostPersistenceChoice::SaveForThisHost | HostPersistenceChoice::SaveInLocalVault
            );
        let wants_vault_password =
            wants_host_secret && persistence_choice == HostPersistenceChoice::SaveInLocalVault;
        let auth_mode_str = match auth_source_kind {
            HostAuthSourceKind::NoAuthentication => Some("no_auth".to_string()),
            HostAuthSourceKind::AskOnConnect => Some("ask".to_string()),
            HostAuthSourceKind::InheritGroup => Some("inherit_group".to_string()),
            _ => None,
        };
        let host_key_path_to_save = if wants_host_secret
            && credential_kind == shellumi_core::CredentialKind::SshKey
            && !key_path.is_empty()
        {
            Some(key_path.clone())
        } else {
            None
        };
        cx.notify();
        let task = cx.background_executor().spawn(async move {
            let runtime = tokio::runtime::Builder::new_current_thread()
                .build()
                .map_err(|error| error.to_string())?;
            runtime.block_on(async {
                let mut store = HostStore::open_with_key(&path, vault_key.as_ref())
                    .await
                    .map_err(|error| error.to_string())?;
                let vid = shellumi_core::VaultId::new(&active_vault_id_task)
                    .map_err(|e| e.to_string())?;
                store.set_vault_id(vid.clone());

                let credential_store = shellumi_core::default_credential_store();
                let vault_store =
                    shellumi_core::VaultCredentialStore::new(credential_store.as_ref(), &vid);
                let op_id = shellumi_core::VaultCredentialStore::generate_credential_id()
                    .map_err(|e| e.to_string())?;
                let now_ts = std::time::SystemTime::now()
                    .duration_since(std::time::UNIX_EPOCH)
                    .unwrap_or_default()
                    .as_secs() as i64;

                let mut planned_new_refs: Vec<String> = Vec::new();
                let mut old_refs: Vec<String> = Vec::new();
                let mut staged_secrets: Vec<(String, String)> = Vec::new();

                // Only the explicit Save as Identity path may read candidate passwords.
                // Exact comparison stays inside the active vault and off the UI thread.
                let reusable_password_kind = matches!(
                    credential_kind,
                    shellumi_core::CredentialKind::Password
                        | shellumi_core::CredentialKind::RdpPassword
                        | shellumi_core::CredentialKind::VncPassword
                        | shellumi_core::CredentialKind::VncUsernamePassword
                );
                if wants_new_identity && reusable_password_kind {
                    identity_id = store
                        .find_matching_password_identity(destination.username(), &raw_password, credential_store.as_ref())
                        .await
                        .map_err(|_| {
                            tracing::warn!("Could not verify reusable password; identity save stopped");
                            "Could not check existing saved credentials. Unlock the system keychain and try again.".to_owned()
                        })?;
                }
                let mut new_identity: Option<shellumi_core::NewIdentity> = None;
                if wants_new_identity && identity_id.is_none() {
                    let password_ref = if !raw_password.is_empty() {
                        let r = vault_store
                            .plan_unique_ref("identity-password")
                            .map_err(|e| e.to_string())?;
                        planned_new_refs.push(r.clone());
                        staged_secrets.push((r.clone(), raw_password.clone()));
                        Some(r)
                    } else {
                        None
                    };
                    let passphrase_ref = if !raw_passphrase.is_empty() {
                        let r = vault_store
                            .plan_unique_ref("identity-passphrase")
                            .map_err(|e| e.to_string())?;
                        planned_new_refs.push(r.clone());
                        staged_secrets.push((r.clone(), raw_passphrase.clone()));
                        Some(r)
                    } else {
                        None
                    };
                    let auth_method = match credential_kind {
                        shellumi_core::CredentialKind::SshKey => {
                            shellumi_core::AuthMethod::PublicKey {
                                key_name: new_identity_name.clone(),
                            }
                        }
                        shellumi_core::CredentialKind::SshAgent => shellumi_core::AuthMethod::Agent,
                        shellumi_core::CredentialKind::Interactive => {
                            shellumi_core::AuthMethod::Interactive
                        }
                        _ => shellumi_core::AuthMethod::Password,
                    };
                    new_identity = Some(shellumi_core::NewIdentity {
                        name: new_identity_name.clone(),
                        username: destination.username().to_string(),
                        auth_method,
                        password_secret_ref: password_ref,
                        key_path: if key_path.is_empty() {
                            None
                        } else {
                            Some(key_path)
                        },
                        passphrase_secret_ref: passphrase_ref,
                        certificate_path: None,
                        tags: new_identity_tags,
                        comment: None,
                    });
                    identity_id = None;
                }

                use shellumi_storage::VaultHostPasswordEdit;
                let vault_password_allowed = !is_remote
                    && matches!(proto, ConnectionProtocol::Rdp | ConnectionProtocol::Vnc | ConnectionProtocol::WinRm)
                    && store
                        .supports_vault_host_passwords()
                        .await
                        .map_err(|e| e.to_string())?;
                if wants_vault_password && !vault_password_allowed {
                    return Err("Vault-backed passwords require the encrypted personal default vault with Google Drive turned off, and an RDP, VNC or WinRM host.".into());
                }
                if wants_host_secret && secret_update_action != shellumi_core::SecretUpdateAction::Remove
                    && raw_password.is_empty() && (existing_vault_password != wants_vault_password)
                    && (existing_vault_password || wants_vault_password) {
                    return Err("Enter the password to change where it is saved. The existing credential remains unchanged.".into());
                }
                let vault_password = wants_vault_password
                    && !raw_password.is_empty()
                    && secret_update_action != shellumi_core::SecretUpdateAction::Remove
                    && vault_password_allowed;
                let vault_secret =
                    vault_password.then(|| shellumi_core::SecretString::new(raw_password.clone()));
                if existing_vault_password
                    && wants_host_secret
                    && secret_update_action == shellumi_core::SecretUpdateAction::Replace
                    && !vault_password
                {
                    return Err(
                        "Enter a new password in an unlocked local vault, or choose Keep Saved."
                            .into(),
                    );
                }
                let keep_vault_password = existing_vault_password
                    && wants_vault_password
                    && !vault_password
                    && secret_update_action == shellumi_core::SecretUpdateAction::Keep;
                let password_edit = if let Some(ref password) = vault_secret {
                    VaultHostPasswordEdit::Replace(
                        vault_key
                            .as_ref()
                            .ok_or("Unlock the vault before saving a password.")?,
                        password,
                    )
                } else if existing_vault_password && !keep_vault_password {
                    VaultHostPasswordEdit::Remove
                } else if keep_vault_password && proto == ConnectionProtocol::WinRm {
                    vault_key
                        .as_ref()
                        .map_or(VaultHostPasswordEdit::Keep, VaultHostPasswordEdit::KeepWinRm)
                } else {
                    VaultHostPasswordEdit::Keep
                };
                // Handle host-scoped secret (SaveForThisHost) via non-secret ref in protocol_config
                let mut host_secret_ref_to_save = existing_host_secret_ref.clone();
                let mut host_passphrase_ref_to_save = existing_host_passphrase_ref.clone();
                if wants_host_secret {
                    if credential_kind == shellumi_core::CredentialKind::SshKey {
                        if let Some(prev) = existing_host_secret_ref.clone() {
                            old_refs.push(prev);
                        }
                        host_secret_ref_to_save = None;
                        plan_host_secret_update(
                            &vault_store,
                            "host-passphrase",
                            passphrase_update_action,
                            &raw_passphrase,
                            &mut host_passphrase_ref_to_save,
                            &mut old_refs,
                            &mut planned_new_refs,
                            &mut staged_secrets,
                        )?;
                    } else {
                        if let Some(prev_pass) = existing_host_passphrase_ref.clone() {
                            old_refs.push(prev_pass);
                        }
                        host_passphrase_ref_to_save = None;
                        if vault_password || keep_vault_password {
                            // Keep the old Keychain item during this opt-in replacement; it
                            // is no longer canonical and is not scheduled for deletion.
                            host_secret_ref_to_save = None;
                        } else {
                            plan_host_secret_update(
                                &vault_store,
                                "host-password",
                                secret_update_action,
                                &raw_password,
                                &mut host_secret_ref_to_save,
                                &mut old_refs,
                                &mut planned_new_refs,
                                &mut staged_secrets,
                            )?;
                        }
                    }
                } else {
                    if let Some(prev) = existing_host_secret_ref.clone() {
                        old_refs.push(prev);
                    }
                    if let Some(prev_pass) = existing_host_passphrase_ref.clone() {
                        old_refs.push(prev_pass);
                    }
                    host_secret_ref_to_save = None;
                    host_passphrase_ref_to_save = None;
                }

                // Unconditionally normalize non-secret auth metadata in protocol_config JSON
                {
                    let mut map = proto_config
                        .as_deref()
                        .and_then(|s| {
                            serde_json::from_str::<serde_json::Map<String, serde_json::Value>>(s)
                                .ok()
                        })
                        .unwrap_or_default();
                    if proto != ConnectionProtocol::WinRm {
                        WinRmHostOptions::strip(&mut map);
                    }
                    if proto != ConnectionProtocol::Ssh {
                        map.remove(shellumi_core::host_logo::SEPARATE_SSH_MONITOR_KEY);
                    }
                    for stale_key in [
                        "host_secret_ref",
                        "host_key_path",
                        "host_passphrase_ref",
                        "auth_mode",
                        "host_logo",
                        shellumi_core::host_logo::DISCOVERED_HOST_LOGO_KEY,
                        shellumi_storage::VAULT_HOST_PASSWORD_MARKER,
                    ] {
                        map.remove(stale_key);
                    }
                    if vault_password || keep_vault_password {
                        map.insert(
                            shellumi_storage::VAULT_HOST_PASSWORD_MARKER.into(),
                            serde_json::Value::Bool(true),
                        );
                    }
                    if let Some(ref r) = host_secret_ref_to_save {
                        map.insert(
                            "host_secret_ref".to_string(),
                            serde_json::Value::String(r.clone()),
                        );
                    }
                    if let Some(ref kp) = host_key_path_to_save {
                        map.insert(
                            "host_key_path".to_string(),
                            serde_json::Value::String(kp.clone()),
                        );
                    }
                    if let Some(ref pr) = host_passphrase_ref_to_save {
                        map.insert(
                            "host_passphrase_ref".to_string(),
                            serde_json::Value::String(pr.clone()),
                        );
                    }
                    if let Some(logo) = discovered_host_logo {
                        map.insert(
                            shellumi_core::host_logo::DISCOVERED_HOST_LOGO_KEY.into(),
                            serde_json::Value::String(logo.into()),
                        );
                    }
                    if let Some(logo) = host_logo {
                        map.insert("host_logo".into(), serde_json::Value::String(logo.into()));
                    }
                    if let Some(ref m) = auth_mode_str {
                        map.insert(
                            "auth_mode".to_string(),
                            serde_json::Value::String(m.clone()),
                        );
                    }
                    proto_config = if map.is_empty() {
                        None
                    } else {
                        serde_json::to_string(&map).ok()
                    };
                }

                // Step 2: Persist durable credential operation journal (Planned)
                let _op_guard = HostStore::acquire_credential_op_guard(&op_id);
                let has_journal = !planned_new_refs.is_empty() || !old_refs.is_empty();
                if has_journal {
                    let op_record = shellumi_storage::CredentialOperationRecord {
                        operation_id: op_id.clone(),
                        vault_id: active_vault_id_task.clone(),
                        target_host_id: id,
                        target_identity_id: identity_id,
                        operation_type: if new_identity.is_some() {
                            "save_host_with_new_identity".to_string()
                        } else {
                            "save_host_credentials".to_string()
                        },
                        old_refs: old_refs.clone(),
                        planned_new_refs: planned_new_refs.clone(),
                        phase: shellumi_storage::CredentialOpPhase::Planned,
                        cleanup_status: shellumi_storage::CredentialCleanupStatus::Pending,
                        last_error: None,
                        updated_at: now_ts,
                    };
                    store
                        .record_credential_operation(&op_record)
                        .await
                        .map_err(|e| e.to_string())?;
                }

                // Step 3: Stage new credentials in the vault-scoped secure store
                let mut staged_refs: Vec<String> = Vec::new();
                for (planned_ref, secret) in &staged_secrets {
                    if let Err(e) = vault_store.store_planned(planned_ref, secret) {
                        for r in &staged_refs {
                            let _ = vault_store.delete(r);
                        }
                        if has_journal {
                            let _ = store
                                .update_credential_operation_phase(
                                    &op_id,
                                    shellumi_storage::CredentialOpPhase::RolledBack,
                                    shellumi_storage::CredentialCleanupStatus::Completed,
                                    Some(&e.to_string()),
                                )
                                .await;
                        }
                        return Err(format!("Failed to store credential: {e}"));
                    }
                    staged_refs.push(planned_ref.clone());
                }
                if has_journal && !staged_refs.is_empty() {
                    store
                        .update_credential_operation_phase(
                            &op_id,
                            shellumi_storage::CredentialOpPhase::Staged,
                            shellumi_storage::CredentialCleanupStatus::Pending,
                            None,
                        )
                        .await
                        .map_err(|e| e.to_string())?;
                }

                let tx_res = store
                    .save_inspector_host_with_group_and_journal_tx(
                        id,
                        &name,
                        &destination,
                        group.as_deref(),
                        &tags,
                        jump_host.as_deref(),
                        startup_snippet_id,
                        proto.as_str(),
                        proto_config.as_deref(),
                        identity_id,
                        new_identity.as_ref(),
                        if has_journal {
                            Some(op_id.as_str())
                        } else {
                            None
                        },
                        is_remote,
                        password_edit,
                    )
                    .await;

                let (saved_host_id, saved_identity_id) = match tx_res {
                    Ok(pair) => pair,
                    Err(error) => {
                        let mut rollback_ok = true;
                        let mut rollback_err = error.to_string();
                        for r in &staged_refs {
                            if let Err(del_err) = vault_store.delete(r) {
                                rollback_ok = false;
                                rollback_err =
                                    format!("{rollback_err}; rollback delete failed: {del_err}");
                            }
                        }
                        if has_journal {
                            let _ = store
                                .update_credential_operation_phase(
                                    &op_id,
                                    shellumi_storage::CredentialOpPhase::RolledBack,
                                    if rollback_ok {
                                        shellumi_storage::CredentialCleanupStatus::Completed
                                    } else {
                                        shellumi_storage::CredentialCleanupStatus::RetryPending
                                    },
                                    Some(&rollback_err),
                                )
                                .await;
                        }
                        return Err(error.to_string());
                    }
                };

                if has_journal {
                    let mut cleanup_ok = true;
                    let mut cleanup_err = None;
                    for old_r in &old_refs {
                        if !store.is_credential_ref_in_use(old_r).await.unwrap_or(true)
                            && vault_store.validate_reference(old_r).is_ok()
                        {
                            if let Err(e) = vault_store.delete(old_r) {
                                cleanup_ok = false;
                                cleanup_err = Some(e.to_string());
                            }
                        }
                    }
                    let _ = store
                        .update_credential_operation_phase(
                            &op_id,
                            if cleanup_ok {
                                shellumi_storage::CredentialOpPhase::Completed
                            } else {
                                shellumi_storage::CredentialOpPhase::Committed
                            },
                            if cleanup_ok {
                                shellumi_storage::CredentialCleanupStatus::Completed
                            } else {
                                shellumi_storage::CredentialCleanupStatus::RetryPending
                            },
                            cleanup_err.as_deref(),
                        )
                        .await;
                }
                Ok::<(i64, Option<i64>), String>((saved_host_id, saved_identity_id))
            })
        });
        cx.spawn(async move |app, cx| {
            let result: Result<(i64, Option<i64>), String> = task.await;
            let _ = app.update(cx, |app, cx| {
                app.saving = false;
                match result {
                    Ok((saved_host_id, _saved_identity_id)) => {
                        let final_host_id = Some(saved_host_id);
                        let target =
                            crate::ui::inspector::coordinator::InspectorTarget::Host(final_host_id);
                        let ok =
                            app.inspector_coordinator
                                .complete_save(&active_vault_id, gen, target);
                        if !ok {
                            tracing::warn!(
                                originating_vault = %active_vault_id,
                                current_vault = %app.active_vault_id,
                                gen = gen,
                                "Discarded stale save completion for host"
                            );
                            return;
                        }

                        let now = std::time::SystemTime::now()
                            .duration_since(std::time::UNIX_EPOCH)
                            .unwrap_or_default()
                            .as_secs();
                        app.connection_ops.bump_host_revision(saved_host_id);
                        app.sync_scheduler.notify_local_mutation(now);
                        app.form = None;
                        app.selected_host_id = final_host_id;
                        app.load_hosts(cx);
                        app.load_identities(cx);
                        app.desktop_command(shellumi_storage::desktop::Command::Refresh, cx);
                        if app.is_active_vault_remote() {
                            app.sync_active_vault(cx);
                        }

                        if let Some(req) = app.inspector_coordinator.take_pending_guard() {
                            app.apply_navigation_request(req, None, cx);
                        } else {
                            app.open_host_inspector(
                                final_host_id,
                                crate::ui::inspector::InspectorMode::View,
                                cx,
                            );
                        }
                    }
                    Err(error) => {
                        if app
                            .inspector_coordinator
                            .fail_save(&active_vid, gen, error.clone())
                        {
                            tracing::warn!("Host inspector save failed");
                            app.form_error = Some(error);
                        }
                    }
                }
                cx.notify();
            });
        })
        .detach();
    }

    pub(crate) fn delete_host(&mut self, id: i64, cx: &mut Context<Self>) {
        let Some(path) = self.active_vault_db_path() else {
            return;
        };
        let active_vault_id = self.active_vault_id.clone();
        let is_remote = self.is_active_vault_remote();
        let vault_key = self.active_vault_key();
        let task = cx.background_executor().spawn(async move {
            let runtime = tokio::runtime::Builder::new_current_thread()
                .build()
                .map_err(|error| error.to_string())?;
            runtime.block_on(async {
                let mut store = HostStore::open_with_key(&path, vault_key.as_ref())
                    .await
                    .map_err(|error| error.to_string())?;
                let vid =
                    shellumi_core::VaultId::new(&active_vault_id).map_err(|e| e.to_string())?;
                store.set_vault_id(vid.clone());
                let existing_host = store.get_host(id).await.map_err(|e| e.to_string())?;
                let host_name = existing_host.as_ref().map(|h| h.name.clone());
                let mut old_refs = Vec::new();
                if let Some(cfg) = existing_host
                    .as_ref()
                    .and_then(|h| h.protocol_config.as_deref())
                    .and_then(|c| serde_json::from_str::<crate::HostAuthMetadata>(c).ok())
                {
                    if let Some(r) = cfg.host_secret_ref {
                        old_refs.push(r);
                    }
                    if let Some(r) = cfg.host_passphrase_ref {
                        old_refs.push(r);
                    }
                }
                let op_id = shellumi_core::VaultCredentialStore::generate_credential_id()
                    .map_err(|e| e.to_string())?;
                let _op_guard = HostStore::acquire_credential_op_guard(&op_id);
                let has_journal = !old_refs.is_empty();
                if has_journal {
                    let now_ts = std::time::SystemTime::now()
                        .duration_since(std::time::UNIX_EPOCH)
                        .unwrap_or_default()
                        .as_secs() as i64;
                    store
                        .record_credential_operation(&shellumi_storage::CredentialOperationRecord {
                            operation_id: op_id.clone(),
                            vault_id: active_vault_id.clone(),
                            target_host_id: Some(id),
                            target_identity_id: None,
                            operation_type: "delete_host".to_string(),
                            old_refs: old_refs.clone(),
                            planned_new_refs: Vec::new(),
                            phase: shellumi_storage::CredentialOpPhase::Planned,
                            cleanup_status: shellumi_storage::CredentialCleanupStatus::Pending,
                            last_error: None,
                            updated_at: now_ts,
                        })
                        .await
                        .map_err(|e| e.to_string())?;
                }
                let sync_mutation = if is_remote {
                    host_name
                        .as_deref()
                        .map(|hname| shellumi_storage::PendingSyncMutation {
                            entity_id: hname,
                            entity_type: "host",
                            version: 0,
                            deleted: true,
                            payload_json: None,
                        })
                } else {
                    None
                };
                let deleted = store
                    .delete_host_with_journal_tx(
                        id,
                        if has_journal {
                            Some(op_id.as_str())
                        } else {
                            None
                        },
                        sync_mutation.as_ref(),
                    )
                    .await
                    .map_err(|error| error.to_string())?;
                if has_journal && deleted {
                    let cred_store = shellumi_core::default_credential_store();
                    let vault_store =
                        shellumi_core::VaultCredentialStore::new(cred_store.as_ref(), &vid);
                    let mut cleanup_ok = true;
                    let mut cleanup_err = None;
                    for r in &old_refs {
                        if !store.is_credential_ref_in_use(r).await.unwrap_or(true)
                            && vault_store.validate_reference(r).is_ok()
                        {
                            if let Err(e) = vault_store.delete(r) {
                                cleanup_ok = false;
                                cleanup_err = Some(e.to_string());
                            }
                        }
                    }
                    let _ = store
                        .update_credential_operation_phase(
                            &op_id,
                            if cleanup_ok {
                                shellumi_storage::CredentialOpPhase::Completed
                            } else {
                                shellumi_storage::CredentialOpPhase::Committed
                            },
                            if cleanup_ok {
                                shellumi_storage::CredentialCleanupStatus::Completed
                            } else {
                                shellumi_storage::CredentialCleanupStatus::RetryPending
                            },
                            cleanup_err.as_deref(),
                        )
                        .await;
                }
                Ok::<_, String>(deleted)
            })
        });
        cx.spawn(async move |app, cx| {
            let result = task.await;
            let _ = app.update(cx, |app, cx| match result {
                Ok(true) => {
                    app.connection_ops.cancel_for_host(id);
                    app.connection_ops.bump_host_revision(id);
                    let now = std::time::SystemTime::now()
                        .duration_since(std::time::UNIX_EPOCH)
                        .unwrap_or_default()
                        .as_secs();
                    app.sync_scheduler.notify_local_mutation(now);
                    app.load_hosts(cx);
                    if app.is_active_vault_remote() {
                        app.sync_active_vault(cx);
                    }
                }
                Ok(false) => {
                    app.desktop.message = Some(format!("Host with ID {id} not found"));
                }
                Err(e) => {
                    app.desktop.message = Some(format!("Failed to delete host: {e}"));
                }
            });
        })
        .detach();
    }

    pub(crate) fn load_hosts(&mut self, cx: &mut Context<Self>) {
        self.vault_load_generation += 1;
        self.connection_ops.cancel_for_vault();
        let gen = self.vault_load_generation;
        let Some(path) = self.active_vault_db_path() else {
            return;
        };
        let active_vault_id = self.active_vault_id.clone();
        let active_vault_id_task = active_vault_id.clone();
        let vault_key = self.active_vault_key();
        self.hosts = HostState::Loading;
        cx.notify();
        let task = cx.background_executor().spawn(async move {
            data_path::prepare_parent(std::path::Path::new(&path))?;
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
                let cred_store = shellumi_core::default_credential_store();
                if let Err(err) = store
                    .reconcile_credential_operations(cred_store.as_ref())
                    .await
                {
                    tracing::warn!(
                        vault_id = %active_vault_id_task,
                        error = %err,
                        "Credential operation reconciliation encountered an error"
                    );
                }
                store.list().await.map_err(|e| e.to_string())
            })
        });
        cx.spawn(async move |app, cx| {
            let result = task.await;
            let _ = app.update(cx, |app, cx| {
                if app.active_vault_id == active_vault_id && app.vault_load_generation == gen {
                    app.hosts = match result {
                        Ok(hosts) => HostState::Loaded(hosts),
                        Err(error) => HostState::Error(error),
                    };
                    cx.notify();
                } else {
                    tracing::warn!(
                        task_vault = %active_vault_id,
                        current_vault = %app.active_vault_id,
                        task_gen = gen,
                        current_gen = app.vault_load_generation,
                        "Discarded stale host load result from superseded vault or operation"
                    );
                }
            });
        })
        .detach();
    }
}

#[allow(clippy::too_many_arguments)]
fn plan_host_secret_update(
    vault_store: &shellumi_core::VaultCredentialStore<'_>,
    purpose: &str,
    action: shellumi_core::SecretUpdateAction,
    raw_secret: &str,
    target_ref: &mut Option<String>,
    old_refs: &mut Vec<String>,
    planned_new_refs: &mut Vec<String>,
    staged_secrets: &mut Vec<(String, String)>,
) -> Result<(), String> {
    match action {
        shellumi_core::SecretUpdateAction::Remove => {
            if let Some(prev) = target_ref.take() {
                old_refs.push(prev);
            }
        }
        shellumi_core::SecretUpdateAction::Keep
            if target_ref.is_some() && raw_secret.is_empty() => {}
        _ => {
            if !raw_secret.is_empty() {
                if let Some(prev) = target_ref.take() {
                    old_refs.push(prev);
                }
                let new_ref = vault_store
                    .plan_unique_ref(purpose)
                    .map_err(|e| e.to_string())?;
                planned_new_refs.push(new_ref.clone());
                staged_secrets.push((new_ref.clone(), raw_secret.to_string()));
                *target_ref = Some(new_ref);
            }
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{HostAuthMetadata, HostAuthSourceKind, HostPersistenceChoice, PersistedHostAuth};
    use shellumi_core::{
        ConnectionProtocol, CredentialKind, EphemeralCredentialStore, SecretUpdateAction,
        VaultCredentialStore, VaultId,
    };

    #[test]
    fn test_persisted_host_auth_restores_ssh_key_passphrase_and_inherit_group() {
        let key_meta = serde_json::to_string(&HostAuthMetadata {
            vault_host_password: false,
            host_secret_ref: None,
            host_key_path: Some("~/.ssh/id_ed25519".to_string()),
            host_passphrase_ref: Some("keychain:shellumi:vault-v1-abc".to_string()),
            auth_mode: None,
        })
        .unwrap();
        let restored = PersistedHostAuth::from_host(ConnectionProtocol::Ssh, None, Some(&key_meta));
        assert_eq!(
            restored.auth_source_kind,
            HostAuthSourceKind::EnterCredentials
        );
        assert_eq!(restored.credential_kind, CredentialKind::SshKey);
        assert_eq!(
            restored.persistence_choice,
            HostPersistenceChoice::SaveForThisHost
        );
        assert_eq!(restored.host_key_path.as_deref(), Some("~/.ssh/id_ed25519"));
        assert_eq!(
            restored.host_passphrase_ref.as_deref(),
            Some("keychain:shellumi:vault-v1-abc")
        );
        assert!(restored.has_host_secret);
        assert!(restored.has_host_passphrase);

        let inherit_meta = serde_json::to_string(&HostAuthMetadata {
            auth_mode: Some("inherit_group".to_string()),
            ..Default::default()
        })
        .unwrap();
        let inherited =
            PersistedHostAuth::from_host(ConnectionProtocol::Rdp, None, Some(&inherit_meta));
        assert_eq!(inherited.auth_source_kind, HostAuthSourceKind::InheritGroup);
    }

    #[test]
    fn test_plan_host_secret_update_keep_replace_remove_semantics() {
        let store = EphemeralCredentialStore::new();
        let vid = VaultId::new("vault-host-edit").unwrap();
        let vault_store = VaultCredentialStore::new(&store, &vid);
        let initial_ref = vault_store
            .store_unique("host-passphrase", "initial-pass")
            .unwrap();

        // Keep with empty input preserves existing ref without staging or deleting.
        let mut target = Some(initial_ref.clone());
        let mut old_refs = Vec::new();
        let mut planned = Vec::new();
        let mut staged = Vec::new();
        plan_host_secret_update(
            &vault_store,
            "host-passphrase",
            SecretUpdateAction::Keep,
            "",
            &mut target,
            &mut old_refs,
            &mut planned,
            &mut staged,
        )
        .unwrap();
        assert_eq!(target.as_deref(), Some(initial_ref.as_str()));
        assert!(old_refs.is_empty());
        assert!(planned.is_empty());

        // Replace stages a new ref and schedules old ref for post-commit cleanup.
        plan_host_secret_update(
            &vault_store,
            "host-passphrase",
            SecretUpdateAction::Replace,
            "rotated-pass",
            &mut target,
            &mut old_refs,
            &mut planned,
            &mut staged,
        )
        .unwrap();
        assert_ne!(target.as_deref(), Some(initial_ref.as_str()));
        assert_eq!(old_refs, vec![initial_ref.clone()]);
        assert_eq!(planned.len(), 1);
        assert_eq!(staged.len(), 1);

        // Remove clears the ref and schedules it for cleanup.
        let replaced_ref = target.clone().unwrap();
        old_refs.clear();
        planned.clear();
        staged.clear();
        plan_host_secret_update(
            &vault_store,
            "host-passphrase",
            SecretUpdateAction::Remove,
            "",
            &mut target,
            &mut old_refs,
            &mut planned,
            &mut staged,
        )
        .unwrap();
        assert_eq!(target, None);
        assert_eq!(old_refs, vec![replaced_ref]);
    }
}

fn build_serial_profile(
    device: &str,
    baud: &str,
    data_bits: u8,
    parity: shellumi_core::SerialParity,
    stop_bits: shellumi_core::SerialStopBits,
    flow_control: shellumi_core::SerialFlowControl,
) -> Result<(SshDestination, String), String> {
    let baud = baud.trim().parse::<u32>().map_err(|_| {
        "Enter a serial baud rate as a positive whole number (e.g. 9600).".to_owned()
    })?;
    let mut config = SerialConfig::new(device, baud).map_err(|error| error.to_string())?;
    config.data_bits = match data_bits {
        5 => shellumi_core::SerialDataBits::Five,
        6 => shellumi_core::SerialDataBits::Six,
        7 => shellumi_core::SerialDataBits::Seven,
        8 => shellumi_core::SerialDataBits::Eight,
        _ => return Err("Select 5, 6, 7, or 8 serial data bits.".to_owned()),
    };
    config.parity = parity;
    config.stop_bits = stop_bits;
    config.flow_control = flow_control;
    config.validate().map_err(|error| error.to_string())?;
    // The existing vault representation still carries a legacy destination.
    // Always write the same validated device to that field and the profile.
    let destination = SshDestination::new(&config.port, "serial", 1).map_err(|_| {
        "Enter a serial device path without whitespace or control characters.".to_owned()
    })?;
    let json = serde_json::to_string(&config)
        .map_err(|_| "Could not encode the serial connection settings.".to_owned())?;
    Ok((destination, json))
}

#[cfg(test)]
mod serial_profile_tests {
    use super::*;
    use shellumi_core::{SerialDataBits, SerialFlowControl, SerialParity, SerialStopBits};

    #[test]
    fn inspector_serial_profile_preserves_framing_and_rejects_bad_baud() {
        let build = |baud| {
            build_serial_profile(
                "COM3",
                baud,
                7,
                SerialParity::Even,
                SerialStopBits::Two,
                SerialFlowControl::Hardware,
            )
        };
        let (destination, json) = build(" 9600 ").unwrap();
        let saved = SerialConfig::from_saved_config(Some(&json), destination.host()).unwrap();
        assert_eq!(destination.host(), "COM3");
        assert_eq!(saved.baud_rate, 9600);
        assert_eq!(saved.data_bits, SerialDataBits::Seven);
        assert_eq!(saved.parity, SerialParity::Even);
        assert_eq!(saved.stop_bits, SerialStopBits::Two);
        assert_eq!(saved.flow_control, SerialFlowControl::Hardware);
        for bad in ["0", "4000001", "", "bogus"] {
            assert!(build(bad).is_err());
        }
    }
}
