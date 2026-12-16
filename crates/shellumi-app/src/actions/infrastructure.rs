//! Infrastructure actions.
use super::*;

impl Shellumi {
    pub(crate) fn initialize_infrastructure_page(&mut self, cx: &mut Context<Self>) {
        tracing::debug!("Opening Infrastructure page");
        self.infra_modal = Some(InfraModalState {
            #[cfg(feature = "monitoring-acceptance")]
            layout: gpui::ScrollHandle::new(),
            #[cfg(feature = "monitoring-acceptance")]
            header_layout: std::array::from_fn(|_| gpui::ScrollHandle::new()),
            managed: None,
            active_tab: InfraModalTab::Managed,
            tab_focus: std::array::from_fn(|_| cx.focus_handle().tab_stop(true)),
            cloud: None,
            cloud_source_focus: std::array::from_fn(|_| cx.focus_handle().tab_stop(true)),
            #[cfg(feature = "monitoring-acceptance")]
            cloud_source_layout: std::array::from_fn(|_| gpui::ScrollHandle::new()),
            error: None,
            status_message: None,
        });
        cx.notify();
    }

    pub(crate) fn open_infrastructure_tab(
        &mut self,
        tab: InfraModalTab,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        if self.page != Some("Integrations") {
            self.navigate_page("Integrations", Some(window), cx);
        }
        if self.page != Some("Integrations") {
            // Navigation may have been stopped by an unsaved editor.
            return;
        }
        if self.infra_modal.is_none() {
            self.initialize_infrastructure_page(cx);
        }
        self.show_infrastructure_tab(tab, cx);
    }

    pub(crate) fn show_infrastructure_tab(&mut self, tab: InfraModalTab, cx: &mut Context<Self>) {
        if tab == InfraModalTab::Managed {
            self.open_discovery_panel(cx);
        } else if let Some(state) = &mut self.infra_modal {
            state.active_tab = tab;
            cx.notify();
        }
    }

    pub(crate) fn export_ansible_inventory_file(&mut self, is_yaml: bool, cx: &mut Context<Self>) {
        let Some(path) = self.active_vault_db_path() else {
            return;
        };
        let active_key = self.active_vault_key();

        if let Some(m) = &mut self.infra_modal {
            m.error = None;
        }
        cx.notify();

        let task = cx.background_executor().spawn(async move {
            let runtime = tokio::runtime::Builder::new_current_thread()
                .build()
                .map_err(|e| e.to_string())?;
            runtime.block_on(async {
                let store = HostStore::open_with_key(&path, active_key.as_ref())
                    .await
                    .map_err(|e| e.to_string())?;
                let hosts = store.list().await.map_err(|e| e.to_string())?;
                let export_items: Vec<HostExportItem> = hosts
                    .into_iter()
                    .map(|h| HostExportItem {
                        name: h.name,
                        hostname: h.destination.host().to_string(),
                        port: h.destination.port().get(),
                        username: Some(h.destination.username().to_string()),
                        group_name: h.group_name,
                        tags: h.tags,
                    })
                    .collect();

                let rendered = if is_yaml {
                    AnsibleInventoryEngine::export_to_yaml(&export_items)
                } else {
                    AnsibleInventoryEngine::export_to_ini(&export_items)
                };
                Ok((export_items.len(), rendered))
            })
        });

        cx.spawn(async move |app, cx| {
            let result = task.await;
            let _ = app.update(cx, |app, cx| {
                if let Some(m) = &mut app.infra_modal {
                    match result {
                        Ok((count, _rendered)) => {
                            m.status_message = Some(format!(
                                "Exported {count} hosts to Ansible inventory format."
                            ));
                        }
                        Err(e) => {
                            m.error = Some(e);
                        }
                    }
                    cx.notify();
                }
            });
        })
        .detach();
    }

    // =========================================================================
    // System Diagnostics & Health Check Engine
    // =========================================================================
}
