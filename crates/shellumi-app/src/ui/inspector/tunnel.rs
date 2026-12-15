#![allow(dead_code)]
//! Tunnel / Port Forwarding inspector rendering and actions for View, Edit, and Create modes.

use crate::theme::{
    accent_blue, caption, danger, rgb, subheader, surface, text_primary, text_secondary, MacTheme,
};
use crate::ui::components::button::{AppButton, ButtonVariant};
use crate::ui::components::form::{error_notice, simple_section};
use crate::ui::components::inspector_shell::InspectorShell;
use crate::ui::inspector::coordinator::{InspectorMode, InspectorTarget};
use crate::ui::layout;
use crate::{SavedTunnel, Shellumi, TextInput, TunnelFormState};
use gpui::{
    div, prelude::*, px, Context, Div, Focusable, FontWeight, IntoElement, ParentElement, Stateful,
    Styled, Window,
};
use shellumi_core::{ForwardingType, PortForwardRule};
use shellumi_storage::HostStore;
use shellumi_ui::components::action_icon::ActionIcon;

impl Shellumi {
    /// Render the unified Tunnel Inspector for viewing, running, or editing a port forward rule.
    pub(crate) fn render_tunnel_inspector(
        &mut self,
        tunnel_id: Option<i64>,
        mode: InspectorMode,
        cx: &mut Context<Self>,
    ) -> Div {
        match mode {
            InspectorMode::View => self.render_tunnel_view_inspector(tunnel_id, cx),
            InspectorMode::Edit | InspectorMode::Create => {
                self.render_tunnel_edit_inspector(tunnel_id, mode == InspectorMode::Create, cx)
            }
        }
    }

    /// Render tunnel inspector in View mode.
    fn render_tunnel_view_inspector(
        &mut self,
        tunnel_id: Option<i64>,
        cx: &mut Context<Self>,
    ) -> Div {
        let tunnel = tunnel_id.and_then(|id| self.tunnels.iter().find(|t| t.id == id));

        let Some(tunnel) = tunnel else {
            return InspectorShell::new(
                div().p_3().child("Port Forward not found"),
                div()
                    .p_3()
                    .child("The selected port forward rule does not exist or was deleted."),
                None::<Div>,
                self.active_inspector_width(),
            );
        };

        let id_val = tunnel.id;
        let t_name = tunnel.name.clone();
        let ftype = tunnel.rule.forwarding_type;
        let type_display = match ftype {
            ForwardingType::Local => "Local (-L)",
            ForwardingType::Remote => "Remote (-R)",
            ForwardingType::Dynamic => "Dynamic SOCKS (-D)",
        };

        let bind_display = shellumi_core::tunnel::tcp_endpoint(
            tunnel.rule.bind_address.as_deref().unwrap_or("localhost"),
            tunnel.rule.bind_port,
        );
        let target_display = if ftype == ForwardingType::Dynamic {
            "SOCKS5 Proxy (dynamic destination)".into()
        } else if let (Some(host), Some(port)) = (&tunnel.rule.target_host, tunnel.rule.target_port)
        {
            shellumi_core::tunnel::tcp_endpoint(host, port)
        } else {
            "—".into()
        };

        let host_name = if let Some(hid) = tunnel.host_id {
            match &self.hosts {
                crate::HostState::Loaded(hosts) => hosts
                    .iter()
                    .find(|h| h.id == hid)
                    .map(|h| h.name.clone())
                    .unwrap_or_else(|| format!("Host #{}", hid)),
                _ => format!("Host #{}", hid),
            }
        } else {
            "— (None)".into()
        };

        let badge = div()
            .px_2()
            .py_0p5()
            .rounded_md()
            .bg(rgb(MacTheme::SURFACE_ACTIVE))
            .text_xs()
            .font_weight(FontWeight::SEMIBOLD)
            .text_color(rgb(MacTheme::ACCENT_BLUE))
            .child("Tunnel");

        let edit_btn = AppButton::with_icon(
            "inspector-edit-tunnel-btn",
            "Edit",
            ButtonVariant::Secondary,
            ActionIcon::Edit,
        )
        .on_click(cx.listener(move |app, _, _, cx| {
            app.open_tunnel_inspector_mode(Some(id_val), InspectorMode::Edit, cx);
        }));

        let close_btn = InspectorShell::close_button(
            "close-tunnel-inspector-btn",
            false,
            |app, _, _, cx| {
                app.inspector_close(cx);
            },
            cx,
        );

        let header = InspectorShell::header(
            t_name.clone(),
            Some(type_display),
            Some(badge.into_any_element()),
            None,
            Some(close_btn),
        );

        let mut body = div().flex().flex_col().gap_3();

        let status = self.tunnel_status(id_val);
        let is_running = status.active();
        let log_open = self
            .tunnel_log
            .as_ref()
            .is_some_and(|(vault, id)| vault == &self.active_vault_id && *id == id_val);

        // Action buttons
        let actions_row = div().flex().flex_wrap().gap_2().child(
            AppButton::with_icon(
                "tunnel-view-toggle-btn",
                if status == shellumi_core::tunnel_runtime::Status::Stopping {
                    "Stopping…"
                } else if is_running {
                    "Stop Tunnel"
                } else {
                    "Start Tunnel"
                },
                if is_running {
                    ButtonVariant::Secondary
                } else {
                    ButtonVariant::Primary
                },
                if is_running {
                    ActionIcon::Stop
                } else {
                    ActionIcon::Play
                },
            )
            .on_click(cx.listener(move |app, _, window, cx| {
                app.toggle_saved_tunnel(id_val, window, cx);
            })),
        );
        let delete = InspectorShell::trash("tunnel-view-delete-btn", "Delete Port Forward")
            .on_click({
                let name_for_del = t_name.clone();
                cx.listener(move |app, _, _, cx| {
                    app.delete_confirm =
                        Some(crate::DeleteTarget::Tunnel(id_val, name_for_del.clone()));
                    cx.notify();
                })
            });

        // Configuration details
        let mut config_items = div().flex().flex_col().gap_1();
        config_items = config_items
            .child(self.render_detail_row("Type", type_display.into()))
            .child(self.render_detail_row(
                if ftype == ForwardingType::Remote {
                    "Remote listener"
                } else {
                    "Local listener"
                },
                bind_display,
            ))
            .child(self.render_detail_row("Status", status.label().into()))
            .child(self.render_detail_row("Destination", target_display))
            .child(self.render_detail_row("SSH Gateway Host", host_name))
            .child(
                self.render_detail_row(
                    "Auto Start",
                    if tunnel.auto_start {
                        "Saved; not implemented"
                    } else {
                        "Disabled"
                    }
                    .into(),
                ),
            );
        body = body.child(simple_section("Port Forward Configuration", config_items));
        body = body.child(
            AppButton::new(
                "tunnel-inspector-log",
                if log_open { "Hide log" } else { "View log" },
                ButtonVariant::Secondary,
            )
            .on_click(cx.listener(move |app, _, _, cx| {
                app.tunnel_log = if log_open {
                    None
                } else {
                    Some((app.active_vault_id.clone(), id_val))
                };
                cx.notify();
            })),
        );
        if log_open {
            let mut logs = div().flex().flex_col().gap_2();
            let mut entries = self
                .tunnel_runtime
                .log(&self.active_vault_id, id_val)
                .peekable();
            if entries.peek().is_none() {
                logs = logs.child(caption("No events in this window yet."));
            }
            for event in entries {
                let secs = event
                    .time
                    .duration_since(std::time::UNIX_EPOCH)
                    .ok()
                    .map(|time| time.as_secs());
                logs = logs.child(caption(format!(
                    "{} UTC · {}",
                    crate::format_file_timestamp(secs),
                    event.message
                )));
            }
            body = body.child(simple_section("Tunnel log", logs));
        }

        InspectorShell::new(
            header,
            body,
            Some(InspectorShell::footer(
                actions_row.child(edit_btn),
                None::<Div>,
                Some(delete.into_any_element()),
            )),
            self.active_inspector_width(),
        )
    }

    /// Render tunnel inspector in Edit or Create mode.
    fn render_tunnel_edit_inspector(
        &mut self,
        _tunnel_id: Option<i64>,
        is_create: bool,
        cx: &mut Context<Self>,
    ) -> Div {
        let Some(form) = &self.tunnel_form else {
            return InspectorShell::new(
                div().p_3().child("Form not initialized"),
                div().p_3().child("Tunnel draft state is missing."),
                None::<Div>,
                self.active_inspector_width(),
            );
        };

        let title = if is_create {
            "New Port Forward"
        } else {
            "Edit Port Forward"
        };

        let back_btn = InspectorShell::close_button(
            "close-tunnel-edit-inspector-btn",
            true,
            |app, _, _, cx| {
                app.inspector_back(cx);
            },
            cx,
        );

        let header = InspectorShell::header(
            title,
            Some("Configure SSH local, remote, or dynamic socks forwarding"),
            None,
            None,
            Some(back_btn),
        );

        let current_ftype = form.forwarding_type;
        let type_selector = super::choices::compact_choices(
            "tunnel-forwarding-types",
            [
                (ForwardingType::Local, "Local"),
                (ForwardingType::Remote, "Remote"),
                (ForwardingType::Dynamic, "SOCKS"),
            ],
            Some(current_ftype),
            cx,
            |app, value, cx| {
                if let Some(form) = app.tunnel_form.as_mut() {
                    form.forwarding_type = value;
                    app.inspector_mark_dirty(cx);
                    cx.notify();
                }
            },
        );

        let mut form_body = div().flex().flex_col().gap_3();

        form_body = form_body
            .child(crate::ui::components::form::required_field(
                "Tunnel Name",
                form.name.clone(),
            ))
            .child(crate::ui::components::form::required_field(
                "Mode",
                type_selector,
            ))
            .child(crate::ui::components::form::required_field(
                "Listen port",
                form.bind_port.clone(),
            ));

        if current_ftype != ForwardingType::Dynamic {
            form_body = form_body
                .child(crate::ui::components::form::required_field(
                    "Destination host",
                    form.target_host.clone(),
                ))
                .child(crate::ui::components::form::required_field(
                    "Destination port",
                    form.target_port.clone(),
                ));
        }

        form_body = form_body.child(self.render_tunnel_host_picker(form.host_id, cx));
        if form.auto_start {
            form_body = form_body.child(caption(
                "This profile has a saved auto-start setting. Desktop forwarding still starts manually.",
            ));
        }

        let mut footer = InspectorShell::footer_surface().flex().flex_col().gap_2();

        if let Some(ref err) = form.error {
            footer = footer.child(error_notice(err.clone()));
        }

        let is_saving = form.saving;
        let buttons_row = div()
            .flex()
            .items_center()
            .justify_end()
            .gap_2()
            .child(
                AppButton::with_icon(
                    "tunnel-inspector-cancel-btn",
                    "Cancel",
                    ButtonVariant::Ghost,
                    ActionIcon::Close,
                )
                .on_click(cx.listener(|app, _, _, cx| {
                    if !app.tunnel_form.as_ref().is_some_and(|f| f.saving) {
                        app.inspector_back(cx);
                    }
                })),
            )
            .child(if is_saving {
                AppButton::with_icon(
                    "tunnel-inspector-save-btn",
                    "Saving…",
                    ButtonVariant::Secondary,
                    ActionIcon::Save,
                )
            } else {
                AppButton::with_icon(
                    "tunnel-inspector-save-btn",
                    if is_create { "Create" } else { "Save" },
                    ButtonVariant::Primary,
                    ActionIcon::Save,
                )
                .on_click(cx.listener(|app, _, _, cx| {
                    app.save_tunnel_inspector(cx);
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

    /// Render SSH host picker for tunnel forwarding.
    fn render_tunnel_host_picker(&self, selected_id: Option<i64>, cx: &mut Context<Self>) -> Div {
        let hosts = match &self.hosts {
            crate::HostState::Loaded(hosts) => hosts.as_slice(),
            _ => &[],
        };

        use crate::ui::components::form::{
            combo_box, combo_box_option, combo_box_trigger, required_field,
        };
        let Some(form) = self.tunnel_form.as_ref() else {
            return div();
        };
        let selected_label = hosts
            .iter()
            .find(|host| Some(host.id) == selected_id)
            .map_or("Select an SSH host", |host| host.name.as_str());
        let expanded = form.host_picker_open;
        let trigger = combo_box_trigger(
            "tunnel-inspector-host-picker",
            selected_label.to_owned(),
            expanded,
        )
        .on_click(cx.listener(|app, _, window, cx| {
            if let Some(form) = app.tunnel_form.as_mut() {
                form.host_picker_open = !form.host_picker_open;
                if form.host_picker_open {
                    form.host_search
                        .update(cx, |field, cx| field.set_value("", cx));
                    form.host_search.focus_handle(cx).focus(window);
                }
                cx.notify();
            }
        }));
        let menu = expanded.then(|| {
            let query = form.host_search.read(cx).value().trim().to_lowercase();
            let mut list = div()
                .id("inspector-ssh-gateways")
                .child(form.host_search.clone());
            let mut matches = 0;
            for host in hosts.iter().filter(|host| {
                host.is_ssh()
                    && (host.name.to_lowercase().contains(&query)
                        || host.destination.host().to_lowercase().contains(&query))
            }) {
                let id = host.id;
                matches += 1;
                list = list.child(
                    combo_box_option(
                        ("tunnel-host-pick", id as u64),
                        host.name.clone(),
                        selected_id == Some(id),
                    )
                    .on_click(cx.listener(move |app, _, _, cx| {
                        if let Some(form) = app.tunnel_form.as_mut() {
                            form.host_id = Some(id);
                            form.host_picker_open = false;
                            app.inspector_mark_dirty(cx);
                            cx.notify();
                        }
                    })),
                );
            }
            if matches == 0 {
                list = list.child(caption("No matching SSH hosts in this vault."));
            }
            list
        });
        required_field("SSH gateway", combo_box(trigger, menu, 270.0))
    }

    /// Open tunnel inspector in a specific mode.
    pub(crate) fn open_tunnel_inspector_mode(
        &mut self,
        tunnel_id: Option<i64>,
        mode: InspectorMode,
        cx: &mut Context<Self>,
    ) {
        let vault_id = self.active_vault_id.clone();
        let target = InspectorTarget::Tunnel(tunnel_id);
        if self
            .inspector_coordinator
            .open(vault_id, target, mode, None)
            && (mode == InspectorMode::Edit || mode == InspectorMode::Create)
        {
            let existing = tunnel_id.and_then(|id| self.tunnels.iter().find(|t| t.id == id));
            let name_val = existing.map(|t| t.name.as_str()).unwrap_or("");
            let ftype_val = existing
                .map(|t| t.rule.forwarding_type)
                .unwrap_or(ForwardingType::Local);
            let bind_val = existing
                .map(|t| t.rule.bind_port.to_string())
                .unwrap_or_else(|| "8080".into());
            let target_host_val = existing
                .and_then(|t| t.rule.target_host.clone())
                .unwrap_or_else(|| "127.0.0.1".into());
            let target_port_val = existing
                .and_then(|t| t.rule.target_port)
                .map(|p| p.to_string())
                .unwrap_or_else(|| "80".into());
            let host_id_val = existing
                .and_then(|t| t.host_id)
                .or_else(|| match &self.hosts {
                    crate::HostState::Loaded(hosts) => {
                        hosts.iter().find(|h| h.is_ssh()).map(|h| h.id)
                    }
                    _ => None,
                });
            let auto_val = existing.map(|t| t.auto_start).unwrap_or(false);

            let name = cx.new(|cx| TextInput::new(cx, name_val, "Tunnel name"));
            let bind_port = cx.new(|cx| TextInput::new(cx, &bind_val, "Bind port"));
            let target_host = cx.new(|cx| TextInput::new(cx, &target_host_val, "Target host"));
            let target_port = cx.new(|cx| TextInput::new(cx, &target_port_val, "Target port"));

            self.observe_inspector_inputs([&name, &bind_port, &target_host, &target_port], cx);

            let host_search = cx.new(|cx| TextInput::new(cx, "", "Search SSH hosts"));
            cx.observe(&host_search, |app, field, cx| {
                if app
                    .tunnel_form
                    .as_ref()
                    .is_some_and(|form| form.host_search == field)
                {
                    cx.notify();
                }
            })
            .detach();
            self.tunnel_form = Some(TunnelFormState {
                host_picker_open: false,
                host_search,
                id: tunnel_id,
                name,
                forwarding_type: ftype_val,
                bind_port,
                target_host,
                target_port,
                host_id: host_id_val,
                auto_start: auto_val,
                error: None,
                saving: false,
            });
        }
        cx.notify();
    }

    /// Save tunnel asynchronously.
    pub(crate) fn save_tunnel_inspector(&mut self, cx: &mut Context<Self>) {
        let Some(gen) = self.inspector_coordinator.start_save() else {
            return;
        };

        let Some(form) = &mut self.tunnel_form else {
            return;
        };
        if form.saving {
            return;
        }

        let active_vid = self.active_vault_id.clone();
        let name = form.name.read(cx).value().trim().to_string();
        let bind_str = form.bind_port.read(cx).value().trim().to_string();
        let target_host_str = form.target_host.read(cx).value().trim().to_string();
        let target_port_str = form.target_port.read(cx).value().trim().to_string();
        let ftype = form.forwarding_type;
        let host_id = form.host_id;
        let auto_start = form.auto_start;
        let id = form.id;
        if id.is_some_and(|id| {
            self.tunnel_runtime
                .status(&active_vid, id)
                .blocks_replacement()
        }) {
            let error = "Stop the tunnel before changing its settings.";
            form.error = Some(error.into());
            self.inspector_coordinator
                .fail_save(&active_vid, gen, error.into());
            cx.notify();
            return;
        }
        let imported_bind = id
            .and_then(|id| self.tunnels.iter().find(|t| t.id == id))
            .map(|t| t.rule.bind_address.as_deref())
            .unwrap_or(Some("127.0.0.1"));
        if !matches!(&self.hosts, crate::HostState::Loaded(hosts) if hosts.iter().any(|h| Some(h.id) == host_id && h.is_ssh()))
        {
            let error = "Select an SSH gateway in this vault.";
            form.error = Some(error.into());
            self.inspector_coordinator
                .fail_save(&active_vid, gen, error.into());
            cx.notify();
            return;
        }

        if name.is_empty() {
            form.error = Some("Tunnel name is required.".into());
            self.inspector_coordinator.fail_save(
                &active_vid,
                gen,
                "Tunnel name is required.".into(),
            );
            cx.notify();
            return;
        }

        let bind_port: u16 = match bind_str.parse() {
            Ok(p) if p > 0 => p,
            _ => {
                form.error = Some("Invalid bind port (must be between 1 and 65535).".into());
                self.inspector_coordinator.fail_save(
                    &active_vid,
                    gen,
                    "Invalid bind port (must be between 1 and 65535).".into(),
                );
                cx.notify();
                return;
            }
        };

        let rule_res = match ftype {
            ForwardingType::Dynamic => PortForwardRule::dynamic(imported_bind, bind_port),
            ForwardingType::Local => {
                let target_port: u16 = match target_port_str.parse() {
                    Ok(p) if p > 0 => p,
                    _ => {
                        form.error = Some("Target port required for local forwarding.".into());
                        self.inspector_coordinator.fail_save(
                            &active_vid,
                            gen,
                            "Target port required for local forwarding.".into(),
                        );
                        cx.notify();
                        return;
                    }
                };
                PortForwardRule::local(imported_bind, bind_port, &target_host_str, target_port)
            }
            ForwardingType::Remote => {
                let target_port: u16 = match target_port_str.parse() {
                    Ok(p) if p > 0 => p,
                    _ => {
                        form.error = Some("Target port required for remote forwarding.".into());
                        self.inspector_coordinator.fail_save(
                            &active_vid,
                            gen,
                            "Target port required for remote forwarding.".into(),
                        );
                        cx.notify();
                        return;
                    }
                };
                PortForwardRule::remote(imported_bind, bind_port, &target_host_str, target_port)
            }
        };

        let rule = match rule_res {
            Ok(r) => r,
            Err(e) => {
                if let Some(ref mut f) = self.tunnel_form {
                    f.error = Some(e.to_string());
                    self.inspector_coordinator
                        .fail_save(&active_vid, gen, e.to_string());
                    cx.notify();
                }
                return;
            }
        };

        form.saving = true;
        form.error = None;
        let Some(db_path) = self.active_vault_db_path() else {
            return;
        };
        let active_vault_id = self.active_vault_id.clone();
        let active_vault_id_task = active_vault_id.clone();
        let vault_key = self.active_vault_key();
        let name_for_msg = name.clone();
        cx.notify();

        let task = cx.background_executor().spawn(async move {
            let runtime = tokio::runtime::Builder::new_current_thread()
                .build()
                .map_err(|e| e.to_string())?;
            runtime.block_on(async {
                let mut store = HostStore::open_with_key(&db_path, vault_key.as_ref())
                    .await
                    .map_err(|e| e.to_string())?;
                if let Ok(vid) = shellumi_core::VaultId::new(&active_vault_id_task) {
                    store.set_vault_id(vid);
                }
                let saved_id = match id {
                    Some(existing_id) => {
                        store
                            .update_tunnel(existing_id, &name, host_id, &rule, auto_start)
                            .await
                            .map_err(|e| e.to_string())?;
                        existing_id
                    }
                    None => store
                        .add_tunnel(&name, host_id, &rule, auto_start)
                        .await
                        .map_err(|e| e.to_string())?,
                };
                Ok::<i64, String>(saved_id)
            })
        });

        cx.spawn(async move |app, cx| {
            let res = task.await;
            let _ = app.update(cx, |app, cx| {
                if let Some(ref mut f) = app.tunnel_form {
                    f.saving = false;
                }
                match res {
                    Ok(saved_id) => {
                        let target = InspectorTarget::Tunnel(Some(saved_id));
                        let ok =
                            app.inspector_coordinator
                                .complete_save(&active_vault_id, gen, target);
                        if !ok {
                            tracing::warn!(
                                originating_vault = %active_vault_id,
                                current_vault = %app.active_vault_id,
                                gen = gen,
                                "Discarded stale save completion for tunnel"
                            );
                            return;
                        }

                        app.tunnel_form = None;
                        app.load_hosts(cx);
                        app.desktop.message = Some(format!(
                            "Port forward '{}' saved successfully",
                            name_for_msg
                        ));

                        if let Some(req) = app.inspector_coordinator.take_pending_guard() {
                            app.apply_navigation_request(req, None, cx);
                        } else {
                            app.open_tunnel_inspector_mode(
                                Some(saved_id),
                                crate::ui::inspector::InspectorMode::View,
                                cx,
                            );
                        }
                    }
                    Err(err) => {
                        if let Some(ref mut f) = app.tunnel_form {
                            f.error = Some(err.clone());
                        }
                        app.inspector_coordinator
                            .fail_save(&active_vault_id, gen, err);
                    }
                }
                cx.notify();
            });
        })
        .detach();
    }

    /// Delete tunnel asynchronously.
    pub(crate) fn delete_tunnel_inspector(&mut self, id: i64, cx: &mut Context<Self>) {
        let vault = self.active_vault_id.clone();
        if self.tunnel_status(id) == shellumi_core::tunnel_runtime::Status::CleanupUnknown {
            self.desktop.message =
                Some("Tunnel retained because its shutdown could not be confirmed.".into());
            cx.notify();
            return;
        }
        if self.tunnel_status(id).active() {
            self.pending_tunnel_delete.insert((vault.clone(), id));
            self.connection_ops.cancel_tunnel(&vault, id);
            self.tunnel_runtime.stop(&vault, id);
            if self.tunnel_status(id).active() {
                cx.notify();
                return;
            }
            self.pending_tunnel_delete.remove(&(vault, id));
        }
        let Some(db_path) = self.active_vault_db_path() else {
            return;
        };
        let active_vault_id = self.active_vault_id.clone();
        if !self
            .pending_tunnel_delete
            .insert((active_vault_id.clone(), id))
        {
            return;
        }
        let active_vault_id_task = active_vault_id.clone();
        let vault_key = self.active_vault_key();
        let task = cx.background_executor().spawn(async move {
            let runtime = tokio::runtime::Builder::new_current_thread()
                .build()
                .map_err(|e| e.to_string())?;
            runtime.block_on(async {
                let mut store = HostStore::open_with_key(&db_path, vault_key.as_ref())
                    .await
                    .map_err(|e| e.to_string())?;
                if let Ok(vid) = shellumi_core::VaultId::new(&active_vault_id_task) {
                    store.set_vault_id(vid);
                }
                let deleted = store.delete_tunnel(id).await.map_err(|e| e.to_string())?;
                if !deleted {
                    return Err(format!("Port forward with ID {id} not found"));
                }
                Ok::<(), String>(())
            })
        });

        cx.spawn(async move |app, cx| {
            let res = task.await;
            let _ = app.update(cx, |app, cx| {
                app.pending_tunnel_delete
                    .remove(&(active_vault_id.clone(), id));
                match res {
                    Ok(()) => {
                        if app.active_vault_id == active_vault_id {
                            app.tunnels.retain(|tunnel| tunnel.id != id);
                            app.load_hosts(cx);
                            if app.inspector_coordinator.active().is_some_and(|entry| {
                                entry.target == InspectorTarget::Tunnel(Some(id))
                            }) {
                                app.inspector_close(cx);
                            }
                            app.desktop.message = Some("Port forward deleted".into());
                        }
                    }
                    Err(e) => {
                        app.desktop.message = Some(format!("Failed to delete port forward: {e}"));
                    }
                }
                cx.notify();
            });
        })
        .detach();
    }
}
