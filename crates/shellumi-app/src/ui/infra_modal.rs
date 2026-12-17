//! Shared Infrastructure page rendering.
use super::*;
use shellumi_ui::components::button::{AppButton, ButtonSize, ButtonVariant};
use shellumi_ui::components::inventory_toolbar::inventory_header;
use shellumi_ui::components::notice::{notice_card, NoticeKind};
use shellumi_ui::components::page_tabs::{page_tab, page_tab_strip};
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
        for (tab, id, label, icon) in [
            (
                InfraModalTab::Managed,
                "infra-tab-managed-discovery",
                "Self-Hosted",
                "server",
            ),
            (
                InfraModalTab::Providers,
                "infra-tab-providers",
                "Cloud Providers",
                "provider_connect",
            ),
            (
                InfraModalTab::Ansible,
                "infra-tab-ansible",
                "Ansible",
                "provider_ansible",
            ),
        ] {
            let selected = modal.active_tab == tab;
            let label = div()
                .flex()
                .items_center()
                .gap_1p5()
                .child(crate::ui::icon::render_icon(icon, selected, 16.0))
                .child(label);
            tabs = tabs.child(
                page_tab(id, label, selected, &modal.tab_focus[tab.index()])
                    .on_click(
                        cx.listener(move |app, _, _, cx| app.show_infrastructure_tab(tab, cx)),
                    )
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
            .when(modal.active_tab == InfraModalTab::Ansible, |pane| {
                pane.overflow_y_scroll()
            });
        if modal.active_tab == InfraModalTab::Ansible {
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
                content = content.child(self.render_cloud_discovery(
                    modal.cloud.as_ref(),
                    &modal.cloud_source_focus,
                    #[cfg(feature = "monitoring-acceptance")]
                    Some(&modal.cloud_source_layout),
                    #[cfg(not(feature = "monitoring-acceptance"))]
                    None,
                    cx,
                ));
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

        // Only tab, provider and step changes start a new transition. Keep
        // the header, focus handles and in-progress form edits steady.
        let id = match modal.active_tab {
            InfraModalTab::Managed => modal.managed.as_ref().map_or_else(
                || gpui::ElementId::from("discovery-sources"),
                |panel| panel.motion_id(),
            ),
            InfraModalTab::Providers => modal.cloud.as_ref().map_or_else(
                || gpui::ElementId::from("cloud-sources"),
                |panel| panel.motion_id(),
            ),
            InfraModalTab::Ansible => gpui::ElementId::from("discovery-ansible"),
        };
        page.child(header).child(shellumi_ui::motion::enter(
            content,
            id,
            self.desktop.preferences.animations_enabled,
            shellumi_ui::motion::Entrance::Section,
        ))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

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
