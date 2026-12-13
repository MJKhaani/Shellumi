//! Shared Infrastructure page rendering.
use super::*;
use shellumi_ui::components::button::{AppButton, ButtonSize, ButtonVariant};
use shellumi_ui::components::inventory_toolbar::inventory_header;
use shellumi_ui::components::notice::{notice_card, NoticeKind};
use shellumi_ui::components::page_tabs::{page_tab, page_tab_strip};
use shellumi_ui::components::segmented_control::{
    segment, segment_navigation, segmented_group, SegmentSize,
};

fn provider_result_indices<'a>(
    results: &'a [DiscoveredHostRecord],
    source: Option<&'a str>,
) -> impl Iterator<Item = usize> + 'a {
    // Preserve the real backing index, not the filtered row position.
    results.iter().enumerate().filter_map(move |(index, host)| {
        source
            .is_none_or(|id| host.provider_id == id)
            .then_some(index)
    })
}

impl Shellumi {
    pub(crate) fn render_infrastructure_page(
        &self,
        modal: &InfraModalState,
        cx: &mut Context<Self>,
    ) -> impl IntoElement {
        let page = div()
            .id("infrastructure-page-container")
            .size_full()
            .min_w_0()
            .min_h_0()
            .flex()
            .flex_col()
            .bg(rgb(MacTheme::CONTENT_BG));

        #[cfg(feature = "monitoring-acceptance")]
        let page = page.track_scroll(&modal.layout);

        let title = div()
            .id("infrastructure-title")
            .flex()
            .flex_shrink_0()
            .items_center()
            .gap_2()
            .child(crate::ui::icon::render_icon("discovery", false, 18.0))
            .child(
                div()
                    .text_sm()
                    .font_weight(FontWeight::SEMIBOLD)
                    .child("Discovery"),
            );
        #[cfg(feature = "monitoring-acceptance")]
        let title = title.track_scroll(&modal.header_layout[0]);

        let mut tabs = page_tab_strip("infrastructure-tabs");
        for (tab, id, label) in [
            (
                InfraModalTab::Managed,
                "infra-tab-managed-discovery",
                "Self-Hosted",
            ),
            (
                InfraModalTab::Providers,
                "infra-tab-providers",
                "Cloud Providers",
            ),
            (InfraModalTab::Ansible, "infra-tab-ansible", "Ansible"),
        ] {
            tabs = tabs.child(
                page_tab(
                    id,
                    label,
                    modal.active_tab == tab,
                    &modal.tab_focus[tab.index()],
                )
                .on_click(cx.listener(move |app, _, _, cx| app.show_infrastructure_tab(tab, cx)))
                .on_key_down(cx.listener(
                    move |app, event: &gpui::KeyDownEvent, window, cx| {
                        if event.keystroke.modifiers.modified() {
                            return;
                        }
                        let Some(next) = tab.navigation_target(&event.keystroke.key) else {
                            return;
                        };
                        if let Some(modal) = &app.infra_modal {
                            window.focus(&modal.tab_focus[next.index()]);
                        }
                        app.show_infrastructure_tab(next, cx);
                        cx.stop_propagation();
                    },
                )),
            );
        }

        #[cfg(feature = "monitoring-acceptance")]
        let tabs = tabs.track_scroll(&modal.header_layout[1]);

        let header = inventory_header("infrastructure-header")
            .min_w_0()
            .gap_x_4()
            .child(title)
            .child(tabs);

        let mut content = div()
            .id(("infrastructure-tab-content", modal.active_tab.index()))
            .flex()
            .flex_col()
            .flex_1()
            .min_w_0()
            .min_h_0()
            .px_6()
            .py_3()
            .gap_3()
            .when(modal.active_tab != InfraModalTab::Managed, |pane| {
                pane.overflow_y_scroll()
            });
        if modal.active_tab != InfraModalTab::Managed {
            if let Some(error) = &modal.error {
                content = content.child(notice_card(NoticeKind::Error, None, error.clone()));
            }
            if let Some(status) = &modal.status_message {
                content = content.child(notice_card(NoticeKind::Info, None, status.clone()));
            }
        }

        match modal.active_tab {
            InfraModalTab::Managed => {
                if let Some(panel) = &modal.managed {
                    content = content.child(self.render_managed_discovery(panel, cx));
                }
            }
            InfraModalTab::Providers => {
                let show_add =
                    modal.show_provider_form || (modal.providers.is_empty() && !modal.is_loading);
                content = content.child(
                    div()
                        .flex()
                        .flex_wrap()
                        .items_center()
                        .justify_between()
                        .gap_2()
                        .child(
                            div()
                                .text_sm()
                                .font_weight(FontWeight::SEMIBOLD)
                                .child("Inventory sources"),
                        )
                        .when(!modal.providers.is_empty(), |header| {
                            header.child(
                                AppButton::sized(
                                    "toggle-provider-form",
                                    if show_add {
                                        "Hide add form"
                                    } else {
                                        "Add provider"
                                    },
                                    ButtonVariant::Ghost,
                                    ButtonSize::Sm,
                                )
                                .on_click(cx.listener(
                                    |app, _, _, cx| {
                                        if let Some(modal) = app.infra_modal.as_mut() {
                                            modal.show_provider_form = !modal.show_provider_form;
                                            cx.notify();
                                        }
                                    },
                                )),
                            )
                        }),
                );
                if show_add {
                    let kinds = [
                        ("AWS", CloudProviderKind::Aws),
                        ("Azure", CloudProviderKind::Azure),
                        ("DigitalOcean", CloudProviderKind::DigitalOcean),
                        ("Ansible file", CloudProviderKind::Ansible),
                    ];
                    let mut kind_picker =
                        segmented_group("cloud-provider-kinds", SegmentSize::Standard)
                            .max_w(px(620.0));
                    for (index, (name, kind)) in kinds.into_iter().enumerate() {
                        kind_picker = kind_picker.child(
                            segment(
                                ("cloud-provider-kind", index),
                                name,
                                SegmentSize::Standard,
                                kind == modal.new_provider_kind,
                                index == 0,
                                !modal.is_loading,
                                &modal.cloud_kind_focus[index],
                            )
                            .when(!modal.is_loading, |control| {
                                control
                                    .on_click(cx.listener(move |app, _, _, cx| {
                                        if let Some(modal) =
                                            app.infra_modal.as_mut().filter(|m| !m.is_loading)
                                        {
                                            modal.new_provider_kind = kind;
                                            cx.notify();
                                        }
                                    }))
                                    .on_key_down(cx.listener(
                                        move |app, event: &gpui::KeyDownEvent, window, cx| {
                                            if event.keystroke.modifiers.modified() {
                                                return;
                                            }
                                            let Some(next) = segment_navigation(
                                                index,
                                                kinds.len(),
                                                &event.keystroke.key,
                                            ) else {
                                                return;
                                            };
                                            if let Some(modal) =
                                                app.infra_modal.as_mut().filter(|m| !m.is_loading)
                                            {
                                                modal.new_provider_kind = kinds[next].1;
                                                modal.cloud_kind_focus[next].focus(window);
                                                cx.notify();
                                                cx.stop_propagation();
                                            }
                                        },
                                    ))
                            }),
                        );
                    }

                    let add_form = div()
                        .flex()
                        .flex_col()
                        .flex_shrink_0()
                        .max_w(px(1000.0))
                        .gap_2()
                        .child(
                            div()
                                .text_xs()
                                .font_weight(FontWeight::BOLD)
                                .text_color(rgb(MacTheme::TEXT_PRIMARY))
                                .child("Add an inventory provider"),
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
                    content = content.child(add_form);
                }

                // Configured Providers List
                let mut prov_list = div()
                    .id("providers-list")
                    .flex()
                    .flex_col()
                    .gap_2()
                    .flex_shrink_0();

                if modal.providers.is_empty() && modal.is_loading {
                    prov_list = prov_list.child(
                        div()
                            .p_4()
                            .rounded_md()
                            .bg(rgb(MacTheme::INPUT_BG))
                            .border_1()
                            .border_color(rgb(MacTheme::SEPARATOR))
                            .text_xs()
                            .text_color(rgb(MacTheme::TEXT_SECONDARY))
                            .child("Loading inventory providers…"),
                    );
                } else {
                    for (p_idx, p) in modal.providers.iter().enumerate() {
                        let pid = p.id.clone();
                        let results_pid = pid.clone();
                        let sync_pid = pid.clone();
                        let selected = modal.selected_provider_id.as_deref() == Some(p.id.as_str());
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
                            .flex_wrap()
                            .gap_2()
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
                                    .flex_wrap()
                                    .gap_2()
                                    .child(
                                        AppButton::control(
                                            ("show-provider-results", p_idx),
                                            ButtonVariant::Ghost,
                                            ButtonSize::Sm,
                                            selected,
                                        )
                                        .on_click(cx.listener(move |app, _, _, cx| {
                                            if let Some(modal) = app.infra_modal.as_mut() {
                                                modal.selected_provider_id =
                                                    Some(results_pid.clone());
                                                cx.notify();
                                            }
                                        }))
                                        .child("View results"),
                                    )
                                    .child(
                                        AppButton::control(
                                            ("sync-prov-btn", p_idx),
                                            ButtonVariant::Secondary,
                                            ButtonSize::Sm,
                                            false,
                                        )
                                        .on_click(cx.listener(move |app, _, _, cx| {
                                            if let Some(modal) = app.infra_modal.as_mut() {
                                                modal.selected_provider_id = Some(sync_pid.clone());
                                            }
                                            app.sync_infra_provider(sync_pid.clone(), cx);
                                        }))
                                        .child("Sync"),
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
                                        .child("Delete"),
                                    ),
                            );
                        prov_list = prov_list.child(card);
                    }
                }
                content = content.child(prov_list);

                let selected_provider = modal
                    .selected_provider_id
                    .as_deref()
                    .and_then(|id| modal.providers.iter().find(|provider| provider.id == id));
                let results = provider_result_indices(
                    &modal.discovered,
                    selected_provider.map(|provider| provider.id.as_str()),
                )
                .collect::<Vec<_>>();
                let results_title = match selected_provider {
                    Some(provider) => format!("{} · {} results", provider.name, results.len()),
                    None => format!("Inventory results ({})", results.len()),
                };
                if !modal.providers.is_empty() || !results.is_empty() {
                    content = content.child(
                        div()
                            .flex()
                            .flex_wrap()
                            .items_center()
                            .justify_between()
                            .gap_2()
                            .child(
                                div()
                                    .text_sm()
                                    .font_weight(FontWeight::SEMIBOLD)
                                    .child(results_title),
                            )
                            .when(selected_provider.is_some(), |header| {
                                header.child(
                                    AppButton::sized(
                                        "infra-show-all-results",
                                        "All providers",
                                        ButtonVariant::Ghost,
                                        ButtonSize::Sm,
                                    )
                                    .on_click(cx.listener(
                                        |app, _, _, cx| {
                                            if let Some(modal) = app.infra_modal.as_mut() {
                                                modal.selected_provider_id = None;
                                                cx.notify();
                                            }
                                        },
                                    )),
                                )
                            }),
                    );
                }
                let mut disc_list = div()
                    .id("discovered-hosts-list")
                    .flex()
                    .flex_col()
                    .gap_2()
                    .flex_shrink_0();

                if results.is_empty() && !modal.providers.is_empty() {
                    disc_list = disc_list.child(
                        div()
                            .p_4()
                            .rounded_md()
                            .bg(rgb(MacTheme::INPUT_BG))
                            .border_1()
                            .border_color(rgb(MacTheme::SEPARATOR))
                            .text_xs()
                            .text_color(rgb(MacTheme::TEXT_SECONDARY))
                            .child("No hosts yet. Sync a provider to review its inventory here."),
                    );
                } else {
                    for h_idx in results {
                        let h = &modal.discovered[h_idx];
                        let record_id = h.id.clone();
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
                            .flex_wrap()
                            .gap_2()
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
                                        app.import_discovered_host_into_inventory(&record_id, cx);
                                    }))
                                    .child("Import host")
                                }
                            });
                        disc_list = disc_list.child(row);
                    }
                }
                content = content.child(disc_list);
            }
            InfraModalTab::Ansible => {
                let ansible_section = div()
                    .flex()
                    .flex_col()
                    .flex_shrink_0()
                    .gap_4()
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
                            .flex_wrap()
                            .gap_3()
                            .child(
                                AppButton::control("export-ansible-ini-btn", ButtonVariant::Primary, ButtonSize::Md, false)
                    .on_click(cx.listener(|app, _, _, cx| {
                                        app.export_ansible_inventory_file(false, cx);
                                    }))
                                    .child("Export Ansible INI"),
                            )
                            .child(
                                AppButton::control("export-ansible-yaml-btn", ButtonVariant::Secondary, ButtonSize::Md, false)
                    .on_click(cx.listener(|app, _, _, cx| {
                                        app.export_ansible_inventory_file(true, cx);
                                    }))
                                    .child("Export Ansible YAML"),
                            ),
                    );
                content = content.child(ansible_section);
            }
        }

        page.child(header).child(content)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn provider_results_filter_keeps_backing_rows() {
        let fixture = |id: &str| DiscoveredHostRecord {
            id: id.into(),
            provider_id: id.into(),
            external_id: "fixture".into(),
            name: "Fixture".into(),
            hostname: "192.0.2.30".into(),
            port: 22,
            username: None,
            state: "running".into(),
            region: None,
            group_path: None,
            tags_json: "{}".into(),
            metadata_json: "{}".into(),
            imported_host_id: None,
            last_seen_at: 0,
        };
        let rows = [fixture("alpha"), fixture("beta"), fixture("alpha")];
        assert_eq!(
            provider_result_indices(&rows, Some("beta")).collect::<Vec<_>>(),
            [1]
        );
        assert_eq!(
            provider_result_indices(&rows, None).collect::<Vec<_>>(),
            [0, 1, 2]
        );
        assert_eq!(provider_result_indices(&rows, Some("unknown")).count(), 0);
    }

    #[test]
    fn infrastructure_tab_keys_wrap_without_provider_results_tab() {
        assert_eq!(
            InfraModalTab::Managed.navigation_target("left"),
            Some(InfraModalTab::Ansible)
        );
        assert_eq!(
            InfraModalTab::Ansible.navigation_target("right"),
            Some(InfraModalTab::Managed)
        );
        assert_eq!(
            InfraModalTab::Providers.navigation_target("end"),
            Some(InfraModalTab::Ansible)
        );
        assert_eq!(
            InfraModalTab::Providers.navigation_target("home"),
            Some(InfraModalTab::Managed)
        );
        assert_eq!(InfraModalTab::Providers.navigation_target("escape"), None);
    }
}
