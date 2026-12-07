//! Desktop public inventory page and its actions.
use super::*;

impl Shellumi {
    pub(super) fn refresh_public_inventory(&mut self, cx: &mut Context<Self>) {
        let keys = self.page == Some("Keychain");
        let home = crate::data_path::user_home_dir();
        let Some(home) = home else {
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
                match result {
                    Ok(records) => app.desktop.public_records = records,
                    Err(error) => app.desktop.message = Some(error),
                }
                cx.notify();
            });
        })
        .detach();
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

        let inventory_controls = {
            use crate::ui::icon::{Icon, IconName};
            use shellumi_ui::components::button::{AppButton, ButtonVariant};
            div()
                .flex()
                .flex_wrap()
                .items_center()
                .gap_2()
                .child(
                    AppButton::responsive_toolbar(
                        if keys {
                            "keychain-grid-btn"
                        } else {
                            "known-hosts-grid-btn"
                        },
                        Icon::new(if list_mode {
                            IconName::ListView
                        } else {
                            IconName::GridView
                        })
                        .size(18.0),
                        if list_mode {
                            "List view (switch to grid)"
                        } else {
                            "Grid view (switch to list)"
                        },
                        ButtonVariant::Secondary,
                        list_mode,
                        true,
                    )
                    .on_click(cx.listener(move |app, _, _, cx| {
                        use crate::app_appearance::InventorySection;
                        let (section, list) = if keys {
                            (InventorySection::Keychain, !app.desktop.keychain_list)
                        } else {
                            (InventorySection::KnownHosts, !app.desktop.known_hosts_list)
                        };
                        app.set_inventory_list(section, list, cx);
                    })),
                )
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
                            app.desktop.known_hosts_descending =
                                !app.desktop.known_hosts_descending;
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
                )
        };
        if keys {
            let action_bar = div()
                .id("keychain-action-bar")
                .flex()
                .items_center()
                .justify_between()
                .flex_wrap()
                .gap_2()
                .px_6()
                .py_3()
                .border_b_1()
                .border_color(rgb(MacTheme::BORDER))
                .child(
                    div()
                        .flex()
                        .items_center()
                        .flex_wrap()
                        .gap_2()
                        .child(
                            button_icon("generate-ssh-key", "private_key", "+ New key")
                                .bg(rgb(MacTheme::ACCENT_BLUE))
                                .border_color(rgb(MacTheme::ACCENT_BLUE))
                                .text_color(rgb(0xffffff))
                                .on_click(
                                    cx.listener(|app, _, window, cx| {
                                        app.start_session(
                                            "Generate SSH identity".into(),
                                            SessionKind::Local,
                                            TerminalCommand::new("ssh-keygen").args(["-t", "ed25519"]),
                                            window,
                                            cx,
                                        )
                                    }),
                                ),
                        )
                        .child(
                            button_icon("new-identity-btn", "identity_card", "+ New Identity").on_click(
                                cx.listener(|app, _, _, cx| {
                                    app.open_identity_inspector_mode(
                                        None,
                                        crate::ui::inspector::InspectorMode::Create,
                                        cx,
                                    );
                                }),
                            ),
                        )
                        .child(
                            button_icon("cert-btn", "certificate", "Certificate").on_click(cx.listener(|app, _, _, cx| {
                                app.desktop.message = Some("Certificate management: add certificates to identities or OpenSSH config.".into());
                                cx.notify();
                            })),
                        )
                        .child(
                            button_icon("fido2-btn", "fido2", "FIDO2").on_click(cx.listener(|app, _, _, cx| {
                                app.desktop.message = Some("FIDO2 hardware keys supported via OpenSSH sk-ecdsa/sk-ed25519 keys.".into());
                                cx.notify();
                            })),
                        ),
                )
                .child(inventory_controls);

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
                keys_grid = keys_grid.child(
                    div()
                        .text_xs()
                        .text_color(rgb(MacTheme::TEXT_TERTIARY))
                        .child(if query.is_empty() {
                            "No public SSH keys found in ~/.ssh."
                        } else {
                            "No matching public keys."
                        }),
                );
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
                identities_grid = identities_grid.child(
                    div()
                        .text_xs()
                        .text_color(rgb(MacTheme::TEXT_TERTIARY))
                        .child(if query.is_empty() {
                            "No saved reusable identities yet."
                        } else {
                            "No matching identities."
                        }),
                );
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
                .child(
                    div()
                        .px_6()
                        .py_2()
                        .child(self.desktop.inventory_search.clone()),
                )
                .child(content_scroll)
        } else {
            // Known Hosts view
            let action_bar = div()
                .id("known-hosts-action-bar")
                .flex()
                .items_center()
                .justify_between()
                .flex_wrap()
                .gap_2()
                .px_6()
                .py_3()
                .border_b_1()
                .border_color(rgb(MacTheme::BORDER))
                .child(
                    button_icon("import-known-hosts", "import", "Import").on_click(cx.listener(
                        |app, _, _, cx| {
                            app.refresh_public_inventory(cx);
                        },
                    )),
                )
                .child(inventory_controls);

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
                hosts_grid = hosts_grid.child(
                    div()
                        .text_xs()
                        .text_color(rgb(MacTheme::TEXT_TERTIARY))
                        .child(if query.is_empty() {
                            "No known-host records found in ~/.ssh/known_hosts."
                        } else {
                            "No matching known hosts."
                        }),
                );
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
