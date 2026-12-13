//! Desktop public inventory page and its actions.
use super::*;

#[derive(Clone, Copy)]
enum FidoAlgorithm {
    Ecdsa,
    Ed25519,
}

impl FidoAlgorithm {
    fn command(self) -> TerminalCommand {
        let algorithm = match self {
            Self::Ecdsa => "ecdsa-sk",
            Self::Ed25519 => "ed25519-sk",
        };
        TerminalCommand::new("ssh-keygen")
            .args(["-t", algorithm, "-w", "internal"])
            // PIN and optional handle passphrase belong to the local console only.
            .env("SSH_ASKPASS_REQUIRE", "never")
    }
}

impl Shellumi {
    pub(super) fn refresh_public_inventory(&mut self, cx: &mut Context<Self>) {
        let keys = self.page == Some("Keychain");
        self.desktop.public_inventory_ready = None;
        let home = crate::data_path::user_home_dir();
        let Some(home) = home else {
            self.desktop.public_inventory_ready = Some(false);
            self.desktop.public_records.clear();
            self.desktop.message = Some("Home directory is unavailable.".into());
            cx.notify();
            return;
        };
        self.desktop.public_records.clear();
        self.desktop.public_selected = 0;
        if keys {
            self.load_identities(cx);
        }
        let task = cx
            .background_executor()
            .spawn(async move { shellumi_storage::desktop::public_ssh_records(&home, keys) });
        cx.spawn(async move |app, cx| {
            let result = task.await;
            let _ = app.update(cx, |app, cx| {
                if app.page != Some(if keys { "Keychain" } else { "Known Hosts" }) {
                    return;
                }
                app.desktop.public_inventory_ready = Some(result.is_ok());
                match result {
                    Ok(records) => app.desktop.public_records = records,
                    Err(error) => app.desktop.message = Some(error),
                }
                cx.notify();
            });
        })
        .detach();
    }
    pub(crate) fn stop_fido_enrollment_in_vault(&mut self, vault: &str) {
        if self
            .desktop
            .fido_enrollment_scope
            .as_ref()
            .is_some_and(|(id, _)| id == vault)
        {
            self.desktop.fido_enrollment_scope = None;
        }
        for pane in self.tabs.iter_mut().flat_map(|tab| &mut tab.panes) {
            if pane.vault_id == vault
                && pane.security_key_enrollment
                && pane.session.take().is_some()
            {
                pane.session_generation = pane.session_generation.wrapping_add(1);
                pane.message = Some("FIDO2 enrollment stopped because the vault changed.".into());
                tracing::debug!(
                    "Stopped local security-key enrollment after a vault context change"
                );
            }
        }
    }

    fn fido_scope_is_current(&self) -> bool {
        self.page == Some("Keychain")
            && self.unlock_vault_modal.is_none()
            && self.active_vault_keys.contains_key(&self.active_vault_id)
            && self
                .desktop
                .fido_enrollment_scope
                .as_ref()
                .is_some_and(|(vault, generation)| {
                    vault == &self.active_vault_id && *generation == self.vault_load_generation
                })
    }

    fn open_fido_enrollment(&mut self, cx: &mut Context<Self>) {
        if self.page != Some("Keychain") || self.unlock_vault_modal.is_some() {
            return;
        }
        if !self.active_vault_keys.contains_key(&self.active_vault_id) {
            self.desktop.message =
                Some("Unlock this window’s vault before generating an SSH security key.".into());
            cx.notify();
            return;
        }
        self.desktop.fido_enrollment_scope =
            Some((self.active_vault_id.clone(), self.vault_load_generation));
        cx.notify();
    }

    fn launch_fido_enrollment(
        &mut self,
        algorithm: FidoAlgorithm,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        if !self.fido_scope_is_current() {
            return;
        }
        let count = self.tabs.len();
        self.start_session(
            "Generate FIDO2 SSH key".into(),
            SessionKind::Local,
            algorithm.command(),
            window,
            cx,
        );
        if self.tabs.len() != count {
            self.desktop.fido_enrollment_scope = None;
            if let Some(tab) = self.tabs.last_mut() {
                if let Some(pane) = tab.panes.first_mut() {
                    pane.security_key_enrollment = true;
                    pane.message = Some("Use the local OpenSSH prompts. When finished, close this tab and review the new key in Keychain.".into());
                    let (tab_id, pane_id) = (tab.id, pane.id);
                    cx.spawn(async move |app, cx| {
                        cx.background_executor().timer(std::time::Duration::from_secs(180)).await;
                        let _ = app.update(cx, |app, cx| {
                            if let Some(pane) = app.tabs.iter_mut().find(|tab| tab.id == tab_id)
                                .and_then(|tab| tab.panes.iter_mut().find(|pane| pane.id == pane_id))
                                .filter(|pane| pane.security_key_enrollment && pane.session.is_some())
                            {
                                pane.session = None;
                                pane.session_generation = pane.session_generation.wrapping_add(1);
                                pane.message = Some("FIDO2 enrollment timed out. Close this tab and retry from Keychain.".into());
                                tracing::debug!("Stopped local FIDO2 enrollment at the timeout");
                                cx.notify();
                            }
                        });
                    }).detach();
                }
            }
            tracing::debug!("Started local OpenSSH hardware-key enrollment");
            cx.notify();
        }
    }

    fn fido_enrollment_card(&self, cx: &mut Context<Self>) -> impl gpui::IntoElement {
        use shellumi_ui::components::button::{AppButton, ButtonSize, ButtonVariant};
        div()
            .w_full()
            .min_w_0()
            .flex()
            .flex_col()
            .gap_2()
            .p_3()
            .rounded_md()
            .bg(rgb(MacTheme::SURFACE))
            .border_1()
            .border_color(rgb(MacTheme::BORDER))
            .child(heading("Generate FIDO2 SSH key"))
            .child(muted("Plug in your security key. OpenSSH will ask you to touch it and may ask for its PIN. A FIDO-capable OpenSSH build is required; no software key will be generated."))
            .child(muted("The authenticator holds the signing secret. Keep the OpenSSH handle on this device and add only the .pub file to an authorized server."))
            .child(div().flex().flex_wrap().gap_2()
                .child(AppButton::sized("fido-generate-ecdsa", "Generate ECDSA-SK", ButtonVariant::Primary, ButtonSize::Sm)
                    .on_click(cx.listener(|app, _, window, cx| app.launch_fido_enrollment(FidoAlgorithm::Ecdsa, window, cx))))
                .child(AppButton::sized("fido-generate-ed25519", "Generate Ed25519-SK", ButtonVariant::Secondary, ButtonSize::Sm)
                    .on_click(cx.listener(|app, _, window, cx| app.launch_fido_enrollment(FidoAlgorithm::Ed25519, window, cx))))
                .child(AppButton::sized("fido-cancel", "Cancel", ButtonVariant::Ghost, ButtonSize::Sm)
                    .on_click(cx.listener(|app, _, _, cx| {
                        app.desktop.fido_enrollment_scope = None;
                        cx.notify();
                    }))))
    }

    pub(super) fn public_inventory_page(
        &self,
        page: &'static str,
        cx: &mut Context<Self>,
    ) -> gpui::Div {
        let keys = page == "Keychain";
        let list_mode = if keys {
            self.desktop.keychain_list
        } else {
            self.desktop.known_hosts_list
        };
        let descending = if keys {
            self.desktop.keychain_descending
        } else {
            self.desktop.known_hosts_descending
        };
        let query = self
            .desktop
            .inventory_search
            .read(cx)
            .value()
            .trim()
            .to_lowercase();
        let mut records: Vec<_> = self
            .desktop
            .public_records
            .iter()
            .enumerate()
            .filter(|(_, record)| {
                query.is_empty()
                    || record.name.to_lowercase().contains(&query)
                    || record.key_type.to_lowercase().contains(&query)
            })
            .collect();
        records.sort_by_key(|(_, record)| record.name.to_lowercase());
        if descending {
            records.reverse();
        }
        let mut identities: Vec<_> = self
            .identities
            .iter()
            .enumerate()
            .filter(|(_, identity)| {
                query.is_empty()
                    || identity.name.to_lowercase().contains(&query)
                    || identity.username.to_lowercase().contains(&query)
                    || identity
                        .tags
                        .iter()
                        .any(|tag| tag.to_lowercase().contains(&query))
            })
            .collect();
        identities.sort_by_key(|(_, identity)| identity.name.to_lowercase());
        if descending {
            identities.reverse();
        }

        use crate::{
            app_appearance::InventorySection,
            ui::icon::{Icon, IconName},
        };
        use shellumi_ui::components::button::{AppButton, ButtonVariant};

        let public_empty = |icon, title, detail| match self.desktop.public_inventory_ready {
            None => div().p_4().child(muted("Reading local SSH records…")),
            Some(false) => div()
                .p_4()
                .child(muted("Local SSH records are unavailable.")),
            Some(true) => shellumi_ui::components::empty_state::empty_state(
                Icon::new(icon).size(28.0),
                title,
                detail,
            ),
        };
        let inventory_controls = action_group()
            .child(inventory_view_toggle(
                if keys {
                    "keychain-grid-btn"
                } else {
                    "known-hosts-grid-btn"
                },
                list_mode,
                if keys {
                    InventorySection::Keychain
                } else {
                    InventorySection::KnownHosts
                },
                cx,
            ))
            .child(
                AppButton::responsive_toolbar(
                    if keys {
                        "keychain-sort-btn"
                    } else {
                        "known-hosts-sort-btn"
                    },
                    Icon::new(IconName::CalendarSort).size(18.0),
                    if descending {
                        "Name: Z–A (switch to A–Z)"
                    } else {
                        "Name: A–Z (switch to Z–A)"
                    },
                    ButtonVariant::Secondary,
                    descending,
                    true,
                )
                .on_click(cx.listener(move |app, _, _, cx| {
                    if keys {
                        app.desktop.keychain_descending = !app.desktop.keychain_descending;
                    } else {
                        app.desktop.known_hosts_descending = !app.desktop.known_hosts_descending;
                    }
                    cx.notify();
                })),
            )
            .child(
                AppButton::responsive_toolbar(
                    if keys {
                        "keychain-refresh-btn"
                    } else {
                        "known-hosts-refresh-btn"
                    },
                    Icon::new(IconName::Refresh).size(18.0),
                    "Refresh inventory",
                    ButtonVariant::Secondary,
                    false,
                    true,
                )
                .on_click(cx.listener(|app, _, _, cx| app.refresh_public_inventory(cx))),
            );
        if keys {
            let action_bar = inventory_toolbar(
                "keychain-action-bar",
                action_group()
                    .child(
                        AppButton::responsive_toolbar(
                            "generate-ssh-key",
                            Icon::new(IconName::PrivateKey).size(20.0),
                            "New key",
                            ButtonVariant::Primary,
                            false,
                            false,
                        )
                        .on_click(cx.listener(|app, _, window, cx| {
                            app.start_session(
                                "Generate SSH identity".into(),
                                SessionKind::Local,
                                TerminalCommand::new("ssh-keygen").args(["-t", "ed25519"]),
                                window,
                                cx,
                            )
                        })),
                    )
                    .child(
                        button_icon("new-identity-btn", "identity_card", "New identity").on_click(
                            cx.listener(|app, _, _, cx| {
                                app.open_identity_inspector_mode(
                                    None,
                                    crate::ui::inspector::InspectorMode::Create,
                                    cx,
                                );
                            }),
                        ),
                    ),
                inventory_controls
                    .child(icon_button("cert-btn", "certificate", "Certificate information").on_click(cx.listener(|app, _, _, cx| {
                        app.desktop.message = Some("Shellumi CLI can register an existing OpenSSH certificate on an identity. The desktop app does not issue or attach SSH certificates.".into());
                        cx.notify();
                    })))
                    .child(icon_button("fido2-btn", "fido2", "Generate FIDO2 SSH key").on_click(
                        cx.listener(|app, _, _, cx| app.open_fido_enrollment(cx)),
                    )),
            );

            let mut keys_grid = if list_mode {
                inventory_table(&["NAME", "KEY TYPE"])
            } else {
                inventory_grid()
            };
            let no_records = records.is_empty();
            for (idx, record) in records.iter().copied() {
                let is_sel = idx == self.desktop.public_selected;
                if list_mode {
                    keys_grid = keys_grid.child(
                        inventory_table_row(is_sel)
                            .id(("key-table-row", idx))
                            .cursor_pointer()
                            .hover(|s| s.bg(rgb(MacTheme::SURFACE_HOVER)))
                            .on_click(cx.listener(move |app, _, _, cx| {
                                app.desktop.public_selected = idx;
                                cx.notify();
                            }))
                            .child(inventory_name_cell("public_key", record.name.clone()))
                            .child(inventory_text_cell(record.key_type.clone())),
                    );
                    continue;
                }
                keys_grid = keys_grid.child(
                    div()
                        .id(("key-card", idx))
                        .h(px(76.0))
                        .flex_shrink_0()
                        .min_w_0()
                        .overflow_hidden()
                        .w(px(250.0))
                        .max_w_full()
                        .p_3p5()
                        .rounded_xl()
                        .bg(rgb(if is_sel {
                            MacTheme::SURFACE_ACTIVE
                        } else {
                            MacTheme::SURFACE
                        }))
                        .border_1()
                        .border_color(rgb(if is_sel {
                            MacTheme::ACCENT_BLUE
                        } else {
                            MacTheme::BORDER
                        }))
                        .flex()
                        .items_center()
                        .gap_3()
                        .cursor_pointer()
                        .hover(|s| s.bg(rgb(MacTheme::SURFACE_HOVER)))
                        .on_click(cx.listener(move |app, _, _, cx| {
                            app.desktop.public_selected = idx;
                            cx.notify();
                        }))
                        .child(
                            div()
                                .flex_shrink_0()
                                .w(px(36.0))
                                .h(px(36.0))
                                .rounded_lg()
                                .bg(rgb(MacTheme::BADGE_NAVY))
                                .flex()
                                .items_center()
                                .justify_center()
                                .text_base()
                                .text_color(rgb(MacTheme::ACCENT_BLUE))
                                .child(
                                    if let Some(p) =
                                        crate::resolve_icon_path("public_key", false, 48)
                                    {
                                        div()
                                            .w(px(36.0))
                                            .h(px(36.0))
                                            .child(gpui::img(p).size_full())
                                            .into_any_element()
                                    } else {
                                        crate::ui::icon::Icon::new(
                                            crate::ui::icon::IconName::PublicKey,
                                        )
                                        .size(36.0)
                                        .into_any_element()
                                    },
                                ),
                        )
                        .child(
                            div()
                                .flex_1()
                                .min_w_0()
                                .overflow_hidden()
                                .flex()
                                .flex_col()
                                .gap_0p5()
                                .child(
                                    div()
                                        .text_sm()
                                        .font_weight(FontWeight::BOLD)
                                        .text_color(rgb(MacTheme::TEXT_PRIMARY))
                                        .w_full()
                                        .overflow_hidden()
                                        .whitespace_nowrap()
                                        .child(record.name.clone()),
                                )
                                .child(
                                    div()
                                        .text_xs()
                                        .text_color(rgb(MacTheme::TEXT_SECONDARY))
                                        .w_full()
                                        .overflow_hidden()
                                        .whitespace_nowrap()
                                        .child(format!("Type {}", record.key_type)),
                                ),
                        ),
                );
            }
            if no_records {
                let (title, detail) = if self.desktop.public_records.is_empty() {
                    (
                        "No public SSH keys",
                        "Local public keys from your SSH directory will appear here.",
                    )
                } else {
                    ("No matching public keys", "Try a different search.")
                };
                keys_grid = div()
                    .w_full()
                    .h(px(150.0))
                    .flex_shrink_0()
                    .child(public_empty(IconName::PublicKey, title, detail));
            }

            let mut identities_grid = if list_mode {
                inventory_table(&["NAME", "USERNAME"])
            } else {
                inventory_grid()
            };
            let no_identities = identities.is_empty();
            for (idx, id) in identities {
                let edit_id = id.id;
                if list_mode {
                    identities_grid = identities_grid.child(
                        inventory_table_row(false)
                            .id(("identity-table-row", idx))
                            .cursor_pointer()
                            .hover(|s| s.bg(rgb(MacTheme::SURFACE_HOVER)))
                            .on_click(cx.listener(move |app, _, _, cx| {
                                app.open_identity_inspector_mode(
                                    Some(edit_id),
                                    crate::ui::inspector::InspectorMode::View,
                                    cx,
                                );
                            }))
                            .child(inventory_name_cell("identity_card", id.name.clone()))
                            .child(inventory_text_cell(id.username.clone())),
                    );
                    continue;
                }
                identities_grid = identities_grid.child(
                    div()
                        .id(("identity-card", idx))
                        .h(px(76.0))
                        .flex_shrink_0()
                        .min_w_0()
                        .overflow_hidden()
                        .w(px(300.0))
                        .max_w_full()
                        .p_3p5()
                        .rounded_xl()
                        .bg(rgb(MacTheme::SURFACE))
                        .border_1()
                        .border_color(rgb(MacTheme::BORDER))
                        .flex()
                        .items_center()
                        .justify_between()
                        .gap_2()
                        .cursor_pointer()
                        .hover(|s| {
                            s.bg(rgb(MacTheme::SURFACE_HOVER))
                                .border_color(rgb(MacTheme::ACCENT_BLUE))
                        })
                        .on_click(cx.listener(move |app, _, _, cx| {
                            app.open_identity_inspector_mode(
                                Some(edit_id),
                                crate::ui::inspector::InspectorMode::View,
                                cx,
                            );
                        }))
                        .child(
                            div()
                                .flex_shrink_0()
                                .w(px(36.0))
                                .h(px(36.0))
                                .rounded_lg()
                                .bg(rgb(MacTheme::BADGE_NAVY))
                                .flex()
                                .items_center()
                                .justify_center()
                                .text_base()
                                .text_color(rgb(MacTheme::ACCENT_BLUE))
                                .child(
                                    if let Some(p) =
                                        crate::resolve_icon_path("identity_card", false, 48)
                                    {
                                        div()
                                            .w(px(36.0))
                                            .h(px(36.0))
                                            .child(gpui::img(p).size_full())
                                            .into_any_element()
                                    } else {
                                        crate::ui::icon::Icon::new(
                                            crate::ui::icon::IconName::IdentityCard,
                                        )
                                        .size(36.0)
                                        .into_any_element()
                                    },
                                ),
                        )
                        .child(
                            div()
                                .flex_1()
                                .min_w_0()
                                .overflow_hidden()
                                .flex()
                                .flex_col()
                                .gap_0p5()
                                .child(
                                    div()
                                        .text_sm()
                                        .font_weight(FontWeight::BOLD)
                                        .text_color(rgb(MacTheme::TEXT_PRIMARY))
                                        .w_full()
                                        .overflow_hidden()
                                        .whitespace_nowrap()
                                        .child(id.name.clone()),
                                )
                                .child(
                                    div()
                                        .text_xs()
                                        .text_color(rgb(MacTheme::TEXT_SECONDARY))
                                        .w_full()
                                        .overflow_hidden()
                                        .whitespace_nowrap()
                                        .child(format!("User: {}", id.username)),
                                ),
                        )
                        .child(
                            div()
                                .id(("edit-identity-badge", idx))
                                .flex_shrink_0()
                                .px_2()
                                .py_1()
                                .rounded_md()
                                .bg(rgb(MacTheme::INPUT_BG))
                                .text_xs()
                                .text_color(rgb(MacTheme::TEXT_SECONDARY))
                                .hover(|s| s.text_color(rgb(MacTheme::TEXT_PRIMARY)))
                                .flex()
                                .items_center()
                                .gap_1()
                                .child(
                                    if let Some(p) = crate::resolve_icon_path("edit", false, 32) {
                                        div()
                                            .w(px(14.0))
                                            .h(px(14.0))
                                            .child(gpui::img(p).size_full())
                                            .into_any_element()
                                    } else {
                                        crate::ui::icon::Icon::new(crate::ui::icon::IconName::Edit)
                                            .size(14.0)
                                            .into_any_element()
                                    },
                                )
                                .child("Edit"),
                        ),
                );
            }
            if no_identities {
                let (title, detail) = if self.identities.is_empty() {
                    (
                        "No identities yet",
                        "Create an identity to reuse SSH or Windows credentials across hosts.",
                    )
                } else {
                    ("No matching identities", "Try a different search.")
                };
                identities_grid = div()
                    .w_full()
                    .h(px(150.0))
                    .flex_shrink_0()
                    .child(self.vault_inventory_empty(IconName::IdentityCard, title, detail));
            }

            let daemon = shellumi_core::probe_keychain_daemon();
            let daemon_card = div()
                .p_3()
                .rounded_lg()
                .bg(rgb(MacTheme::SURFACE))
                .border_1()
                .border_color(rgb(MacTheme::BORDER))
                .flex()
                .items_center()
                .justify_between()
                .child(
                    div()
                        .flex()
                        .items_center()
                        .gap_2()
                        .child(
                            div()
                                .text_sm()
                                .font_weight(FontWeight::BOLD)
                                .text_color(rgb(MacTheme::TEXT_PRIMARY))
                                .child(format!("🔐 OS Keychain Daemon: {}", daemon.backend_name)),
                        )
                        .child(
                            div()
                                .p_1()
                                .rounded_md()
                                .text_xs()
                                .bg(if daemon.is_available {
                                    rgba(0x30d15826)
                                } else {
                                    rgba(0xffd60a26)
                                })
                                .text_color(if daemon.is_available {
                                    rgb(MacTheme::SUCCESS)
                                } else {
                                    rgb(MacTheme::WARNING)
                                })
                                .child(if daemon.is_available {
                                    "ACTIVE"
                                } else {
                                    "FALLBACK"
                                }),
                        ),
                )
                .child(
                    div()
                        .text_xs()
                        .text_color(rgb(MacTheme::TEXT_TERTIARY))
                        .child(format!("Daemon: {}", daemon.daemon_identifier)),
                );

            let content_scroll = div()
                .id("keychain-content-scroll")
                .flex_1()
                .min_h_0()
                .overflow_y_scroll()
                .p_6()
                .flex()
                .flex_col()
                .gap_4()
                .children(self.render_local_key_review(cx))
                .child(
                    div()
                        .text_sm()
                        .font_weight(FontWeight::BOLD)
                        .text_color(rgb(MacTheme::TEXT_SECONDARY))
                        .child("Keys"),
                )
                .child(keys_grid)
                .child(
                    div()
                        .text_sm()
                        .font_weight(FontWeight::BOLD)
                        .text_color(rgb(MacTheme::TEXT_SECONDARY))
                        .child("Identities"),
                )
                .child(identities_grid)
                .child(div().h(px(8.0)))
                .child(daemon_card);

            div()
                .flex_1()
                .min_w_0()
                .h_full()
                .flex()
                .flex_col()
                .bg(rgb(MacTheme::CONTENT_BG))
                .child(action_bar)
                .children(
                    self.fido_scope_is_current()
                        .then(|| self.fido_enrollment_card(cx)),
                )
                .child(
                    div()
                        .px_6()
                        .py_2()
                        .child(self.desktop.inventory_search.clone()),
                )
                .child(content_scroll)
        } else {
            // Known Hosts view
            let action_bar = inventory_toolbar(
                "known-hosts-action-bar",
                button_icon("import-known-hosts", "import", "Import")
                    .on_click(cx.listener(|app, _, _, cx| app.refresh_public_inventory(cx))),
                inventory_controls,
            );

            let mut hosts_grid = if list_mode {
                inventory_table(&["HOSTNAME", "KEY TYPE"])
            } else {
                inventory_grid()
            };
            let no_records = records.is_empty();
            for (idx, record) in records {
                if list_mode {
                    hosts_grid = hosts_grid.child(
                        inventory_table_row(false)
                            .id(("known-host-table-row", idx))
                            .child(inventory_name_cell("fingerprint", record.name.clone()))
                            .child(inventory_text_cell(record.key_type.clone())),
                    );
                    continue;
                }
                hosts_grid = hosts_grid.child(
                    div()
                        .id(("known-host-card", idx))
                        .h(px(76.0))
                        .flex_shrink_0()
                        .min_w_0()
                        .overflow_hidden()
                        .w(px(250.0))
                        .max_w_full()
                        .p_3p5()
                        .rounded_xl()
                        .bg(rgb(MacTheme::SURFACE))
                        .border_1()
                        .border_color(rgb(MacTheme::BORDER))
                        .flex()
                        .items_center()
                        .gap_3()
                        .cursor_pointer()
                        .hover(|s| s.bg(rgb(MacTheme::SURFACE_HOVER)))
                        .child(
                            div()
                                .flex_shrink_0()
                                .w(px(36.0))
                                .h(px(36.0))
                                .rounded_lg()
                                .bg(rgb(MacTheme::BADGE_NAVY))
                                .flex()
                                .items_center()
                                .justify_center()
                                .text_base()
                                .text_color(rgb(MacTheme::ACCENT_BLUE))
                                .child(
                                    if let Some(p) =
                                        crate::resolve_icon_path("fingerprint", false, 48)
                                    {
                                        div()
                                            .w(px(36.0))
                                            .h(px(36.0))
                                            .child(gpui::img(p).size_full())
                                            .into_any_element()
                                    } else {
                                        crate::ui::icon::Icon::new(
                                            crate::ui::icon::IconName::Fingerprint,
                                        )
                                        .size(36.0)
                                        .into_any_element()
                                    },
                                ),
                        )
                        .child(
                            div()
                                .flex_1()
                                .min_w_0()
                                .overflow_hidden()
                                .flex()
                                .flex_col()
                                .gap_0p5()
                                .child(
                                    div()
                                        .text_sm()
                                        .font_weight(FontWeight::BOLD)
                                        .text_color(rgb(MacTheme::TEXT_PRIMARY))
                                        .w_full()
                                        .overflow_hidden()
                                        .whitespace_nowrap()
                                        .child(record.name.clone()),
                                ),
                        ),
                );
            }
            if no_records {
                let (title, detail) = if self.desktop.public_records.is_empty() {
                    ("No known hosts", "Verified server keys from your local SSH known_hosts file will appear here.")
                } else {
                    ("No matching known hosts", "Try a different search.")
                };
                hosts_grid = div().w_full().min_h_0().flex_1().child(public_empty(
                    IconName::KnownHosts,
                    title,
                    detail,
                ));
            }

            let content_scroll = div()
                .id("known-hosts-content-scroll")
                .flex_1()
                .min_h_0()
                .overflow_y_scroll()
                .p_6()
                .flex()
                .flex_col()
                .gap_4()
                .child(
                    div()
                        .text_sm()
                        .font_weight(FontWeight::BOLD)
                        .text_color(rgb(MacTheme::TEXT_SECONDARY))
                        .child("Known Hosts"),
                )
                .child(hosts_grid);

            div()
                .flex_1()
                .min_w_0()
                .h_full()
                .flex()
                .flex_col()
                .bg(rgb(MacTheme::CONTENT_BG))
                .child(action_bar)
                .child(
                    div()
                        .px_6()
                        .py_2()
                        .child(self.desktop.inventory_search.clone()),
                )
                .child(content_scroll)
        }
    }
}

// Hosts-inspired inventory layout primitives with matching header and row columns.
pub(super) fn inventory_grid() -> gpui::Div {
    div()
        .w_full()
        .min_w_0()
        .flex_shrink_0()
        .flex()
        .items_start()
        .flex_wrap()
        .gap_3()
}

fn inventory_column() -> gpui::Div {
    div().flex_1().min_w_0().overflow_hidden()
}

pub(super) fn inventory_table(headers: &[&str]) -> gpui::Div {
    let header = div()
        .flex()
        .items_center()
        .gap_3()
        .px_4()
        .py_2()
        .text_xs()
        .font_weight(FontWeight::BOLD)
        .text_color(rgb(MacTheme::TEXT_TERTIARY))
        .bg(rgb(MacTheme::INPUT_BG))
        .border_b_1()
        .border_color(rgb(MacTheme::BORDER))
        .children(
            headers
                .iter()
                .map(|label| inventory_column().truncate().child((*label).to_owned())),
        );
    div()
        .w_full()
        .min_w_0()
        .flex_shrink_0()
        .flex()
        .flex_col()
        .border_1()
        .border_color(rgb(MacTheme::BORDER))
        .rounded_xl()
        .overflow_hidden()
        .bg(rgb(MacTheme::SURFACE))
        .child(header)
}

pub(super) fn inventory_table_row(selected: bool) -> gpui::Div {
    div()
        .w_full()
        .min_w_0()
        .flex_shrink_0()
        .flex()
        .items_center()
        .gap_3()
        .px_4()
        .py_2p5()
        .border_b_1()
        .border_color(rgb(MacTheme::BORDER))
        .bg(rgb(if selected {
            MacTheme::SURFACE_ACTIVE
        } else {
            MacTheme::SURFACE
        }))
}

pub(super) fn inventory_text_cell(value: impl Into<gpui::SharedString>) -> gpui::Div {
    inventory_column()
        .text_xs()
        .text_color(rgb(MacTheme::TEXT_SECONDARY))
        .truncate()
        .child(value.into())
}

pub(super) fn inventory_name_cell(icon: &str, name: impl Into<gpui::SharedString>) -> gpui::Div {
    inventory_column()
        .flex()
        .items_center()
        .gap_2()
        .child(
            div()
                .w(px(22.0))
                .h(px(22.0))
                .flex_shrink_0()
                .child(crate::ui::icon::render_icon(icon, false, 22.0)),
        )
        .child(
            div()
                .flex_1()
                .min_w_0()
                .text_sm()
                .font_weight(FontWeight::SEMIBOLD)
                .text_color(rgb(MacTheme::TEXT_PRIMARY))
                .truncate()
                .child(name.into()),
        )
}

#[cfg(test)]
mod fido_tests {
    use super::FidoAlgorithm;

    #[test]
    fn enrollment_uses_only_hardware_key_algorithms_and_the_internal_provider() {
        for (kind, expected) in [
            (FidoAlgorithm::Ecdsa, "ecdsa-sk"),
            (FidoAlgorithm::Ed25519, "ed25519-sk"),
        ] {
            let command = kind.command();
            assert_eq!(command.program, "ssh-keygen");
            assert_eq!(command.args, ["-t", expected, "-w", "internal"]);
            assert_eq!(
                command.env.get("SSH_ASKPASS_REQUIRE").map(String::as_str),
                Some("never")
            );
        }
    }
}
