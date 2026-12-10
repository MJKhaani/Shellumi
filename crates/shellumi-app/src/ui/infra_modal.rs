//! Infra modal rendering.
use super::*;
use shellumi_ui::components::button::{AppButton, ButtonSize, ButtonVariant};
use shellumi_ui::components::notice::{notice_card, NoticeKind};

impl Shellumi {
    pub(crate) fn render_infra_modal(
        &self,
        modal: &InfraModalState,
        cx: &mut Context<Self>,
    ) -> impl IntoElement {
        let dedicated_discovery = self.page == Some("Discovery");
        let embedded = matches!(self.page, Some("Integrations" | "Discovery"));
        let overlay = div()
            .id("infra-modal-overlay")
            .occlude()
            .absolute()
            .top_0()
            .left_0()
            .size_full()
            .bg(rgba(0x000000bb))
            .flex()
            .items_center()
            .justify_center()
            .p_6();

        let mut modal_box = div()
            .id("infra-modal-container")
            .w(px(780.0))
            .max_h_full()
            .flex()
            .flex_col()
            .bg(rgb(MacTheme::SURFACE))
            .border_1()
            .border_color(rgb(MacTheme::SEPARATOR))
            .rounded_xl()
            .p_5()
            .gap_4();

        #[cfg(feature = "monitoring-acceptance")]
        {
            modal_box = modal_box.track_scroll(&modal.layout);
        }

        // Header
        let header = div()
            .flex()
            .items_center()
            .justify_between()
            .border_b_1()
            .border_color(rgb(MacTheme::SEPARATOR))
            .pb_3()
            .child(
                div()
                    .flex()
                    .items_center()
                    .gap_2()
                    .child(
                        if let Some(p) = resolve_icon_path(
                            if dedicated_discovery {
                                "discovery"
                            } else {
                                "infrastructure"
                            },
                            false,
                            48,
                        ) {
                            div()
                                .w(px(22.0))
                                .h(px(22.0))
                                .child(gpui::img(p).size_full())
                                .into_any_element()
                        } else {
                            div().child("☁️").into_any_element()
                        },
                    )
                    .child(
                        div()
                            .text_lg()
                            .font_weight(FontWeight::BOLD)
                            .text_color(rgb(MacTheme::TEXT_PRIMARY))
                            .child(if dedicated_discovery {
                                "Discovery"
                            } else {
                                "Infrastructure inventory"
                            }),
                    ),
            )
            .child(
                AppButton::control(
                    "dismiss-infra-modal-btn",
                    ButtonVariant::Secondary,
                    ButtonSize::Sm,
                    false,
                )
                .when(embedded, |element| element.hidden())
                .on_click(cx.listener(|app, _, _, cx| {
                    app.dismiss_infra_modal(cx);
                }))
                .child("✕ Close"),
            );
        modal_box = modal_box.child(header);

        if let Some(error) = &modal.error {
            modal_box = modal_box.child(notice_card(NoticeKind::Error, None, error.clone()));
        }
        if let Some(status) = &modal.status_message {
            modal_box = modal_box.child(notice_card(NoticeKind::Info, None, status.clone()));
        }

        // Tab Strip
        let current_tab = modal.active_tab;
        let tabs = div()
            .flex()
            .flex_wrap()
            .items_center()
            .gap_2()
            .border_b_1()
            .border_color(rgb(MacTheme::SEPARATOR))
            .pb_2()
            .child(
                AppButton::control(
                    "infra-tab-providers",
                    ButtonVariant::Secondary,
                    ButtonSize::Md,
                    current_tab == InfraModalTab::Providers,
                )
                .on_click(cx.listener(|app, _, _, cx| {
                    if let Some(m) = &mut app.infra_modal {
                        m.active_tab = InfraModalTab::Providers;
                        cx.notify();
                    }
                }))
                .child("☁️ Providers"),
            )
            .child(
                AppButton::control(
                    "infra-tab-discovered",
                    ButtonVariant::Secondary,
                    ButtonSize::Md,
                    current_tab == InfraModalTab::Discovered,
                )
                .on_click(cx.listener(|app, _, _, cx| {
                    if let Some(m) = &mut app.infra_modal {
                        m.active_tab = InfraModalTab::Discovered;
                        cx.notify();
                    }
                }))
                .child(format!("🖥 Discovered Hosts ({})", modal.discovered.len())),
            )
            .child(
                AppButton::control(
                    "infra-tab-ansible",
                    ButtonVariant::Secondary,
                    ButtonSize::Md,
                    current_tab == InfraModalTab::Ansible,
                )
                .on_click(cx.listener(|app, _, _, cx| {
                    if let Some(m) = &mut app.infra_modal {
                        m.active_tab = InfraModalTab::Ansible;
                        cx.notify();
                    }
                }))
                .child("🅰️ Ansible Inventory"),
            );
        let tabs = tabs.child(
            crate::ui::components::AppButton::control(
                "infra-tab-managed-discovery",
                crate::ui::components::ButtonVariant::Secondary,
                crate::ui::components::ButtonSize::Md,
                current_tab == InfraModalTab::Managed,
            )
            .child("Discovery")
            .on_click(cx.listener(|app, _, _, cx| app.open_discovery_panel(cx))),
        );
        if !dedicated_discovery {
            modal_box = modal_box.child(tabs);
        }

        match current_tab {
            InfraModalTab::Managed => {
                if let Some(panel) = &modal.managed {
                    modal_box = modal_box.child(self.render_managed_discovery(panel, cx));
                }
            }
            InfraModalTab::Providers => {
                // Add Provider Form
                let current_kind = modal.new_provider_kind;
                let kind_picker = div()
                    .flex()
                    .items_center()
                    .gap_2()
                    .child(
                        AppButton::control(
                            "kind-aws",
                            ButtonVariant::Secondary,
                            ButtonSize::Sm,
                            current_kind == CloudProviderKind::Aws,
                        )
                        .on_click(cx.listener(|app, _, _, cx| {
                            if let Some(m) = &mut app.infra_modal {
                                m.new_provider_kind = CloudProviderKind::Aws;
                                cx.notify();
                            }
                        }))
                        .child("☁️ AWS"),
                    )
                    .child(
                        AppButton::control(
                            "kind-azure",
                            ButtonVariant::Secondary,
                            ButtonSize::Sm,
                            current_kind == CloudProviderKind::Azure,
                        )
                        .on_click(cx.listener(|app, _, _, cx| {
                            if let Some(m) = &mut app.infra_modal {
                                m.new_provider_kind = CloudProviderKind::Azure;
                                cx.notify();
                            }
                        }))
                        .child("🔷 Azure"),
                    )
                    .child(
                        AppButton::control(
                            "kind-do",
                            ButtonVariant::Secondary,
                            ButtonSize::Sm,
                            current_kind == CloudProviderKind::DigitalOcean,
                        )
                        .on_click(cx.listener(|app, _, _, cx| {
                            if let Some(m) = &mut app.infra_modal {
                                m.new_provider_kind = CloudProviderKind::DigitalOcean;
                                cx.notify();
                            }
                        }))
                        .child("🌊 DigitalOcean"),
                    )
                    .child(
                        AppButton::control(
                            "kind-ansible",
                            ButtonVariant::Secondary,
                            ButtonSize::Sm,
                            current_kind == CloudProviderKind::Ansible,
                        )
                        .on_click(cx.listener(|app, _, _, cx| {
                            if let Some(m) = &mut app.infra_modal {
                                m.new_provider_kind = CloudProviderKind::Ansible;
                                cx.notify();
                            }
                        }))
                        .child("🅰️ Ansible"),
                    );

                let add_form = div()
                    .flex()
                    .flex_col()
                    .gap_2()
                    .p_3()
                    .bg(rgb(MacTheme::INPUT_BG))
                    .rounded_md()
                    .border_1()
                    .border_color(rgb(MacTheme::SEPARATOR))
                    .child(
                        div()
                            .text_xs()
                            .font_weight(FontWeight::BOLD)
                            .text_color(rgb(MacTheme::TEXT_PRIMARY))
                            .child("Connect New Infrastructure Provider:"),
                    )
                    .child(kind_picker)
                    .child(
                        div()
                            .flex()
                            .gap_2()
                            .child(div().flex_1().child(modal.new_provider_name.clone()))
                            .child(div().w(px(220.0)).child(modal.new_provider_region.clone())),
                    )
                    .child(
                        div()
                            .flex()
                            .gap_2()
                            .child(div().flex_1().child(modal.new_provider_path.clone()))
                            .child(
                                AppButton::control(
                                    "create-provider-btn",
                                    ButtonVariant::Primary,
                                    ButtonSize::Md,
                                    false,
                                )
                                .on_click(cx.listener(|app, _, _, cx| {
                                    app.create_infra_provider(cx);
                                }))
                                .child("+ Add Provider"),
                            ),
                    );
                modal_box = modal_box.child(add_form);

                // Configured Providers List
                let mut prov_list = div()
                    .id("providers-list")
                    .flex()
                    .flex_col()
                    .gap_2()
                    .max_h(px(240.0))
                    .overflow_y_scroll();

                if modal.providers.is_empty() {
                    prov_list = prov_list.child(
                        div()
                            .p_4()
                            .rounded_md()
                            .bg(rgb(MacTheme::INPUT_BG))
                            .border_1()
                            .border_color(rgb(MacTheme::SEPARATOR))
                            .text_xs()
                            .text_color(rgb(MacTheme::TEXT_SECONDARY))
                            .child("No infrastructure providers configured yet."),
                    );
                } else {
                    for (p_idx, p) in modal.providers.iter().enumerate() {
                        let pid = p.id.clone();
                        let sync_pid = p.id.clone();
                        let icon = match p.provider_kind.as_str() {
                            "aws" => "☁️",
                            "azure" => "🔷",
                            "digitalocean" => "🌊",
                            "ansible" => "🅰️",
                            _ => "🌐",
                        };

                        let card = div()
                            .id(("provider-card", p_idx))
                            .flex()
                            .items_center()
                            .justify_between()
                            .p_3()
                            .rounded_md()
                            .bg(rgb(MacTheme::SURFACE))
                            .border_1()
                            .border_color(rgb(MacTheme::SEPARATOR))
                            .child(
                                div().flex().flex_col().gap_0p5().child(
                                    div()
                                        .flex()
                                        .items_center()
                                        .gap_2()
                                        .child(div().text_sm().child(icon))
                                        .child(
                                            div()
                                                .text_sm()
                                                .font_weight(FontWeight::BOLD)
                                                .text_color(rgb(MacTheme::TEXT_PRIMARY))
                                                .child(p.name.clone()),
                                        )
                                        .child(
                                            div()
                                                .px_1p5()
                                                .py_0p5()
                                                .rounded_sm()
                                                .bg(rgb(MacTheme::SURFACE_HOVER))
                                                .text_xs()
                                                .text_color(rgb(MacTheme::TEXT_PRIMARY))
                                                .child(p.provider_kind.to_uppercase()),
                                        ),
                                ),
                            )
                            .child(
                                div()
                                    .flex()
                                    .items_center()
                                    .gap_2()
                                    .child(
                                        AppButton::control(
                                            ("sync-prov-btn", p_idx),
                                            ButtonVariant::Secondary,
                                            ButtonSize::Sm,
                                            false,
                                        )
                                        .on_click(cx.listener(move |app, _, _, cx| {
                                            app.sync_infra_provider(sync_pid.clone(), cx);
                                        }))
                                        .child("⚡ Sync"),
                                    )
                                    .child(
                                        AppButton::control(
                                            ("del-prov-btn", p_idx),
                                            ButtonVariant::Danger,
                                            ButtonSize::Sm,
                                            false,
                                        )
                                        .on_click(cx.listener(move |app, _, _, cx| {
                                            app.delete_infra_provider(pid.clone(), cx);
                                        }))
                                        .child("🗑 Delete"),
                                    ),
                            );
                        prov_list = prov_list.child(card);
                    }
                }
                modal_box = modal_box.child(prov_list);
            }
            InfraModalTab::Discovered => {
                let mut disc_list = div()
                    .id("discovered-hosts-list")
                    .flex()
                    .flex_col()
                    .gap_2()
                    .max_h(px(420.0))
                    .overflow_y_scroll();

                if modal.discovered.is_empty() {
                    disc_list = disc_list.child(
                        div()
                            .p_4()
                            .rounded_md()
                            .bg(rgb(MacTheme::INPUT_BG))
                            .border_1()
                            .border_color(rgb(MacTheme::SEPARATOR))
                            .text_xs()
                            .text_color(rgb(MacTheme::TEXT_SECONDARY))
                            .child("No hosts discovered yet. Connect a provider and trigger Sync, or import an inventory file."),
                    );
                } else {
                    for (h_idx, h) in modal.discovered.iter().enumerate() {
                        let is_imported = h.imported_host_id.is_some();
                        let state_badge = if h.state.eq_ignore_ascii_case("running")
                            || h.state.eq_ignore_ascii_case("active")
                        {
                            "🟢 Running"
                        } else {
                            "🔴 Stopped"
                        };

                        let row = div()
                            .id(("disc-host-card", h_idx))
                            .flex()
                            .items_center()
                            .justify_between()
                            .p_3()
                            .rounded_md()
                            .bg(rgb(MacTheme::SURFACE))
                            .border_1()
                            .border_color(rgb(MacTheme::SEPARATOR))
                            .child(
                                div()
                                    .flex()
                                    .flex_col()
                                    .gap_0p5()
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
                                                    .child(h.name.clone()),
                                            )
                                            .child(
                                                div()
                                                    .px_1p5()
                                                    .py_0p5()
                                                    .rounded_sm()
                                                    .bg(rgb(MacTheme::INPUT_BG))
                                                    .text_xs()
                                                    .text_color(rgb(MacTheme::TEXT_SECONDARY))
                                                    .child(state_badge),
                                            )
                                            .child({
                                                let reg = h.region.as_deref().unwrap_or("-");
                                                div()
                                                    .text_xs()
                                                    .text_color(rgb(MacTheme::TEXT_TERTIARY))
                                                    .child(format!("[{reg}]"))
                                            }),
                                    )
                                    .child(
                                        div()
                                            .text_xs()
                                            .font_family(MONOSPACE_FONT)
                                            .text_color(rgb(MacTheme::TEXT_SECONDARY))
                                            .child(format!(
                                                "{}@{}:{}",
                                                h.username.as_deref().unwrap_or("user"),
                                                h.hostname,
                                                h.port
                                            )),
                                    ),
                            )
                            .child({
                                if is_imported {
                                    div()
                                        .id(("imported-badge", h_idx))
                                        .px_2p5()
                                        .py_1()
                                        .rounded_md()
                                        .bg(rgb(MacTheme::SURFACE_HOVER))
                                        .border_1()
                                        .border_color(rgb(MacTheme::SUCCESS))
                                        .text_xs()
                                        .text_color(rgb(MacTheme::TEXT_PRIMARY))
                                        .child(format!(
                                            "✅ Imported (ID: {})",
                                            h.imported_host_id.unwrap_or(0)
                                        ))
                                } else {
                                    AppButton::control(
                                        ("import-host-btn", h_idx),
                                        ButtonVariant::Primary,
                                        ButtonSize::Sm,
                                        false,
                                    )
                                    .on_click(cx.listener(move |app, _, _, cx| {
                                        app.import_discovered_host_into_inventory(h_idx, cx);
                                    }))
                                    .child("📥 Import Host")
                                }
                            });
                        disc_list = disc_list.child(row);
                    }
                }
                modal_box = modal_box.child(disc_list);
            }
            InfraModalTab::Ansible => {
                let ansible_section = div()
                    .flex()
                    .flex_col()
                    .gap_4()
                    .p_4()
                    .rounded_md()
                    .bg(rgb(MacTheme::INPUT_BG))
                    .border_1()
                    .border_color(rgb(MacTheme::SEPARATOR))
                    .child(
                        div()
                            .text_sm()
                            .font_weight(FontWeight::BOLD)
                            .text_color(rgb(MacTheme::TEXT_PRIMARY))
                            .child("Export Shellumi Inventory to Ansible"),
                    )
                    .child(
                        div()
                            .text_xs()
                            .text_color(rgb(MacTheme::TEXT_SECONDARY))
                            .child("Generate fully compliant Ansible static and dynamic inventory formats from your current Shellumi hosts, groups, and tags."),
                    )
                    .child(
                        div()
                            .flex()
                            .gap_3()
                            .child(
                                AppButton::control("export-ansible-ini-btn", ButtonVariant::Primary, ButtonSize::Md, false)
                    .on_click(cx.listener(|app, _, _, cx| {
                                        app.export_ansible_inventory_file(false, cx);
                                    }))
                                    .child("📤 Export to Ansible INI"),
                            )
                            .child(
                                AppButton::control("export-ansible-yaml-btn", ButtonVariant::Secondary, ButtonSize::Md, false)
                    .on_click(cx.listener(|app, _, _, cx| {
                                        app.export_ansible_inventory_file(true, cx);
                                    }))
                                    .child("📤 Export to Ansible YAML"),
                            ),
                    );
                modal_box = modal_box.child(ansible_section);
            }
        }

        if embedded {
            div()
                .size_full()
                .min_h_0()
                .flex()
                .flex_col()
                .p_6()
                .child(modal_box.w_full())
                .into_any_element()
        } else {
            overlay.child(modal_box).into_any_element()
        }
    }
}
