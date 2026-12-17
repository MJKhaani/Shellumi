//! Operator-approved layers of read-only CDP, independent of the import decision.
use super::super::managed_discovery_cdp::LayerTrust;
use super::*;
use shellumi_core::infrastructure::cdp::CdpSwitch;
use std::collections::BTreeMap;
use std::sync::{
    atomic::{AtomicBool, Ordering},
    Arc,
};

const MAX_TARGETS: usize = 512;

struct KeyRow {
    ip: IpAddr,
    name: String,
    status: Result<LayerTrust, String>,
    approved: bool,
}

impl KeyRow {
    fn selectable(&self) -> bool {
        matches!(
            self.status,
            Ok(LayerTrust::Known | LayerTrust::New(_))
                | Ok(LayerTrust::Changed {
                    presented: Some(_),
                    replaceable: true,
                    ..
                })
        )
    }

    fn bulk_select(&mut self, verified_new: bool) {
        if if verified_new {
            matches!(self.status, Ok(LayerTrust::New(_)))
        } else {
            matches!(self.status, Ok(LayerTrust::Known))
        } {
            self.approved = true;
        }
    }
}

pub(super) struct Run {
    id: uuid::Uuid,
    seed: IpAddr,
    identity: i64,
    legacy: bool,
    layer: usize,
    seen: BTreeSet<IpAddr>,
    keys: Vec<KeyRow>,
    skipped: usize,
    failures: Vec<(IpAddr, String)>,
    limited: bool,
    cancel: Arc<AtomicBool>,
}

impl Drop for Run {
    fn drop(&mut self) {
        self.cancel.store(true, Ordering::Release);
    }
}

fn probe(targets: Vec<(IpAddr, String)>, legacy: bool, cancel: &AtomicBool) -> Vec<KeyRow> {
    targets
        .into_iter()
        .take_while(|_| !cancel.load(Ordering::Acquire))
        .map(|(ip, name)| KeyRow {
            ip,
            name,
            status: super::super::managed_discovery_cdp::inspect_layer_key(ip, legacy),
            approved: false,
        })
        .collect()
}

fn candidates(reports: Vec<CdpSwitch>, seed: IpAddr) -> Vec<VmCandidate> {
    reports
        .into_iter()
        .filter_map(|report| {
            let addresses: BTreeSet<_> = report
                .management_addresses
                .into_iter()
                .chain(report.entry_addresses)
                .filter_map(|ip| reviewed_ip(&ip.to_string()))
                .collect();
            // The seed reported by its neighbors is not a new switch.
            if addresses.contains(&seed) {
                return None;
            }
            Some(VmCandidate {
                stable_id: format!("cdp:{}", report.device_id),
                name: report.device_id,
                host: None,
                addresses: addresses.into_iter().collect(),
                os_icon: report.os_icon,
            })
        })
        .collect()
}

fn take_frontier(
    items: &[VmCandidate],
    seen: &mut BTreeSet<IpAddr>,
) -> (Vec<(IpAddr, String)>, bool) {
    let mut frontier = BTreeMap::new();
    let mut limited = false;
    for item in items {
        for &ip in &item.addresses {
            if seen.contains(&ip) {
                continue;
            }
            if seen.len() == MAX_TARGETS {
                limited = true;
                continue;
            }
            seen.insert(ip);
            frontier.insert(ip, item.name.clone());
        }
    }
    (frontier.into_iter().collect(), limited)
}

fn finish(panel: &mut DiscoveryPanel) {
    if let Some(run) = panel.cdp_layers.take() {
        let failures = run.failures.len();
        let examples = run
            .failures
            .iter()
            .take(3)
            .map(|(ip, error)| format!("{ip}: {error}"))
            .collect::<Vec<_>>()
            .join(" ");
        panel.cdp_layer_summary = Some(format!(
            "{} switches found · {} addresses skipped · {} reads failed. {}{}",
            panel.rows.len(),
            run.skipped,
            failures,
            if run.limited {
                "Discovery reached a preview safety limit. "
            } else {
                ""
            },
            examples,
        ));
        panel.reviewed_source = Some(run.seed.to_string());
        panel.source_expanded = panel.rows.is_empty();
        if panel.rows.is_empty() {
            panel.result.clone_from(&panel.cdp_layer_summary);
        }
    }
}

impl Shellumi {
    pub(super) fn start_cdp_layers(&mut self, cx: &mut Context<Self>) {
        let legacy = self.desktop.preferences.allow_legacy_ssh_algorithms;
        let Some(panel) = self.discovery_mut() else {
            return;
        };
        let Some(seed) = reviewed_ip(panel.endpoint.read(cx).value()) else {
            self.discovery_error("Enter a usable seed switch IP address.", cx);
            return;
        };
        let Some(identity) = panel.ssh_identity else {
            self.discovery_error("Select a saved SSH identity for the switches.", cx);
            return;
        };
        let id = uuid::Uuid::new_v4();
        let cancel = Arc::new(AtomicBool::new(false));
        panel.cdp_layers = Some(Run {
            id,
            seed,
            identity,
            legacy,
            layer: 0,
            seen: BTreeSet::from([seed]),
            keys: Vec::new(),
            skipped: 0,
            failures: Vec::new(),
            limited: false,
            cancel: Arc::clone(&cancel),
        });
        panel.cdp_layer_summary = None;
        panel.rows.clear();
        panel.visited.clear();
        panel.filter.update(cx, |input, cx| input.set_value("", cx));
        panel.reset_result_position();
        panel.identity_picker = None;
        panel.issue = None;
        panel.result = None;
        panel.imported_group = None;
        panel.busy = true;
        tracing::debug!("Starting layered CDP with credential-free seed key review");
        cx.notify();
        let task = cx
            .background_executor()
            .spawn(async move { probe(vec![(seed, "Seed switch".into())], legacy, &cancel) });
        cx.spawn(async move |app, cx| {
            let mut keys = task.await;
            let seed_trusted = keys.first_mut().is_some_and(|row| {
                row.bulk_select(false);
                row.approved
            });
            let _ = app.update(cx, |app, cx| {
                let Some(panel) = app.discovery_mut() else {
                    return;
                };
                let Some(run) = panel.cdp_layers.as_mut().filter(|run| run.id == id) else {
                    return;
                };
                run.keys = keys;
                panel.busy = false;
                if seed_trusted {
                    // Discover already selected the seed; never do this for a neighbor.
                    app.continue_cdp_layer(cx);
                }
                cx.notify();
            });
        })
        .detach();
    }

    fn continue_cdp_layer(&mut self, cx: &mut Context<Self>) {
        let current_legacy = self.desktop.preferences.allow_legacy_ssh_algorithms;
        let Some(panel) = self.discovery_mut().filter(|panel| !panel.busy) else {
            return;
        };
        let Some(run) = panel.cdp_layers.as_ref() else {
            return;
        };
        if !run.keys.iter().any(|key| key.approved && key.selectable()) {
            return;
        }
        let identity_id = run.identity;
        let legacy = run.legacy;
        let vault = panel.scope.vault_id.clone();
        if current_legacy != legacy {
            self.discovery_error(
                "SSH algorithm settings changed. Restart discovery to review the keys again.",
                cx,
            );
            return;
        }
        let Some(identity) = self
            .identities
            .iter()
            .find(|identity| identity.id == identity_id && !identity.is_imported_ssh_key())
            .map(SavedIdentity::to_identity)
        else {
            self.discovery_error(
                "The selected identity is no longer available on this device.",
                cx,
            );
            return;
        };
        if !matches!(
            identity.auth_method,
            shellumi_core::AuthMethod::Password
                | shellumi_core::AuthMethod::PublicKey { .. }
                | shellumi_core::AuthMethod::Certificate { .. }
        ) {
            self.discovery_error(
                "Choose a saved SSH password, local key, or certificate identity.",
                cx,
            );
            return;
        }
        if identity
            .password_secret_ref
            .as_deref()
            .is_some_and(|reference| reference != shellumi_storage::VAULT_IDENTITY_PASSWORD_MARKER)
        {
            self.discovery_error(
                "Re-enter this identity’s password to save it in the vault before discovery.",
                cx,
            );
            return;
        }
        let Ok(vault_id) = shellumi_core::VaultId::new(&vault) else {
            self.discovery_error("The active vault is unavailable.", cx);
            return;
        };
        let store = shellumi_core::default_credential_store();
        let validator = shellumi_core::VaultCredentialStore::new(store.as_ref(), &vault_id);
        if identity
            .passphrase_secret_ref
            .as_deref()
            .is_some_and(|reference| validator.validate_reference(reference).is_err())
        {
            self.discovery_error(
                "The selected identity does not have vault-scoped credentials.",
                cx,
            );
            return;
        }
        let vault_password = identity.password_secret_ref.as_deref()
            == Some(shellumi_storage::VAULT_IDENTITY_PASSWORD_MARKER);
        if matches!(identity.auth_method, shellumi_core::AuthMethod::Password) && !vault_password {
            self.discovery_error(
                "The selected identity does not have a saved SSH password.",
                cx,
            );
            return;
        }
        let database = self.active_vault_db_path();
        let key = self.active_vault_key();
        let Some(panel) = self.discovery_mut() else {
            return;
        };
        let Some(run) = panel.cdp_layers.as_ref() else {
            return;
        };
        let id = run.id;
        let seed = run.seed;
        let mut seen = run.seen.clone();
        let cancel = Arc::clone(&run.cancel);
        // Keep the review intact until the vault credential has resolved.
        let approved: Vec<_> = run
            .keys
            .iter()
            .filter(|row| row.approved && row.selectable())
            .map(|row| row.ip)
            .collect();
        panel.busy = true;
        panel.issue = None;
        cx.notify();

        let username = identity.username.clone();
        let resolve = cx.background_executor().spawn(async move {
            if !vault_password {
                return Ok::<_, String>(None);
            }
            let database = database.ok_or("The active vault could not be opened.")?;
            let key = key.ok_or("Unlock the active vault to use this password.")?;
            let runtime = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .map_err(|_| "Could not start discovery.")?;
            runtime.block_on(async move {
                let mut store = HostStore::open_existing_with_key(&database, Some(&key))
                    .await
                    .map_err(|_| "Could not open the active vault.")?;
                store.set_vault_id(vault_id);
                store
                    .resolve_active_identity_password(identity_id, &username, Some(&key))
                    .await
                    .map(Some)
                    .map_err(|_| "Could not read the selected identity’s password.".into())
            })
        });
        // Use the same identity throughout the approved layer. The password
        // does not become a field in the review or survive the background read.
        cx.spawn(async move |app, cx| {
            let password = resolve.await;
            let _ = app.update(cx, |app, cx| {
                let Some(panel) = app.discovery_mut() else {
                    return;
                };
                let Some(run) = panel.cdp_layers.as_mut().filter(|run| run.id == id) else {
                    return;
                };
                let password = match password {
                    Ok(password) => password,
                    Err(error) => {
                        tracing::warn!("Could not resolve the selected CDP identity");
                        panel.busy = false;
                        panel.issue = Some(error);
                        cx.notify();
                        return;
                    }
                };
                let keys = std::mem::take(&mut run.keys);
                run.skipped += keys.len() - approved.len();
                let task = cx.background_executor().spawn(async move {
                    let runtime = tokio::runtime::Builder::new_current_thread()
                        .enable_all()
                        .build();
                    let mut reports = Vec::new();
                    let mut failed = Vec::new();
                    let mut read = Vec::new();
                    let mut report_limited = false;
                    for row in keys.into_iter().filter(|row| approved.contains(&row.ip)) {
                        if cancel.load(Ordering::Acquire) {
                            break;
                        }
                        let result = (|| {
                            let runtime = runtime
                                .as_ref()
                                .map_err(|_| "Could not start the SSH reader.")?;
                            super::super::managed_discovery_cdp::approve_layer_key(
                                row.ip,
                                legacy,
                                row.status?,
                            )?;
                            if cancel.load(Ordering::Acquire) {
                                return Err("Discovery was cancelled.".into());
                            }
                            let destination = shellumi_core::SshDestination::new(
                                &row.ip.to_string(),
                                &identity.username,
                                22,
                            )
                            .map_err(|_| "Could not prepare the switch address.")?;
                            let result =
                                runtime.block_on(super::super::managed_discovery_cdp::collect(
                                    destination,
                                    identity.clone(),
                                    password.clone(),
                                    legacy,
                                ))?;
                            match result {
                                CdpRead::Inventory(switches) => Ok(switches),
                                CdpRead::Review(_) => Err(
                                    "The SSH key changed after review. No CDP login was attempted."
                                        .into(),
                                ),
                            }
                        })();
                        match result {
                            Ok(switches) => {
                                let remaining =
                                    (MAX_PREVIEW_ROWS * 4).saturating_sub(reports.len());
                                report_limited |= switches.len() > remaining;
                                reports.extend(switches.into_iter().take(remaining));
                                read.push(row.ip);
                            }
                            Err(error) => {
                                tracing::warn!("An approved CDP read did not complete");
                                failed.push((row.ip, error));
                            }
                        }
                    }
                    let items = candidates(reports, seed);
                    let (frontier, limited) = take_frontier(&items, &mut seen);
                    let next = probe(frontier, legacy, &cancel);
                    (items, next, seen, failed, read, limited || report_limited)
                });
                cx.spawn(async move |app, cx| {
                    let (items, next, seen, failed, read, limited) = task.await;
                    let _ = app.update(cx, |app, cx| {
                        let Some(panel) = app.discovery_mut() else {
                            return;
                        };
                        let Some(run) = panel.cdp_layers.as_mut().filter(|run| run.id == id) else {
                            return;
                        };
                        run.seen = seen;
                        run.layer += 1;
                        run.keys = next;
                        run.failures.extend(failed);
                        run.limited |= limited;
                        panel.visited.extend(read);
                        let mut index: BTreeMap<_, _> = panel
                            .rows
                            .iter()
                            .enumerate()
                            .map(|(i, row)| (row.item.stable_id.clone(), i))
                            .collect();
                        for mut item in items {
                            if let Some(&i) = index.get(&item.stable_id) {
                                let row = &mut panel.rows[i];
                                item.addresses.extend_from_slice(&row.item.addresses);
                                item.addresses.sort_unstable();
                                item.addresses.dedup();
                                item.os_icon = item.os_icon.or_else(|| row.item.os_icon.clone());
                                let initial = if item.addresses.len() == 1 {
                                    item.addresses[0].to_string()
                                } else {
                                    String::new()
                                };
                                let address = cx.new(|cx| {
                                    TextInput::new(cx, &initial, "Choose or enter an IP address")
                                });
                                *row = Row::new(item, address);
                            } else if panel.rows.len() < MAX_PREVIEW_ROWS {
                                let initial = if item.addresses.len() == 1 {
                                    item.addresses[0].to_string()
                                } else {
                                    String::new()
                                };
                                let address = cx.new(|cx| {
                                    TextInput::new(cx, &initial, "Choose or enter an IP address")
                                });
                                index.insert(item.stable_id.clone(), panel.rows.len());
                                panel.rows.push(Row::new(item, address));
                            } else {
                                run.limited = true;
                            }
                        }
                        panel.busy = false;
                        tracing::debug!(
                            layer = run.layer,
                            next = run.keys.len(),
                            "Prepared CDP layer"
                        );
                        if run.keys.is_empty() {
                            finish(panel);
                        }
                        cx.notify();
                    });
                })
                .detach();
            });
        })
        .detach();
    }

    pub(super) fn render_cdp_layer(
        &self,
        panel: &DiscoveryPanel,
        run: &Run,
        cx: &mut Context<Self>,
    ) -> Div {
        let id = run.id;
        let layer = run.layer;
        let selected = run.keys.iter().filter(|row| row.approved).count();
        let mut body = div().flex().flex_1().min_h_0().flex_col().gap_3()
            .child(discovery_section_title(
                if run.layer == 0 { "Review seed switch SSH key".into() } else { format!("Review layer {} SSH keys", run.layer) },
                "Verify fingerprints against a trusted source. Only selected addresses will receive the SSH login.",
            ));
        if let Some(issue) = &panel.issue {
            body = body.child(self.discovery_error_label(issue.clone(), cx));
        }
        if panel.busy {
            body = body.child(notice_card(
                NoticeKind::Info,
                None,
                "Checking SSH keys or reading approved switches…",
            ));
        } else {
            let bulk = |button_id, label, verified_new| {
                AppButton::sized(button_id, label, ButtonVariant::Secondary, ButtonSize::Sm)
                    .on_click(cx.listener(move |app, _, _, cx| {
                        if let Some(run) = app
                            .discovery_mut()
                            .filter(|panel| !panel.busy)
                            .and_then(|panel| panel.cdp_layers.as_mut())
                            .filter(|run| run.id == id && run.layer == layer)
                        {
                            for row in &mut run.keys {
                                row.bulk_select(verified_new);
                            }
                            cx.notify();
                        }
                    }))
            };
            body = body.child(
                div()
                    .flex()
                    .flex_wrap()
                    .gap_2()
                    .when(
                        run.keys
                            .iter()
                            .any(|row| matches!(row.status, Ok(LayerTrust::Known))),
                        |body| {
                            body.child(bulk("cdp-select-trusted", "Select trusted switches", false))
                        },
                    )
                    .when(
                        run.keys
                            .iter()
                            .any(|row| matches!(row.status, Ok(LayerTrust::New(_)))),
                        |body| {
                            body.child(bulk(
                                "cdp-select-verified",
                                "Select all independently verified new keys",
                                true,
                            ))
                        },
                    )
                    .when(selected > 0, |body| {
                        body.child(
                            AppButton::sized(
                                "cdp-select-none",
                                "Clear selection",
                                ButtonVariant::Ghost,
                                ButtonSize::Sm,
                            )
                            .on_click(cx.listener(
                                move |app, _, _, cx| {
                                    if let Some(run) = app
                                        .discovery_mut()
                                        .filter(|panel| !panel.busy)
                                        .and_then(|panel| panel.cdp_layers.as_mut())
                                        .filter(|run| run.id == id && run.layer == layer)
                                    {
                                        for row in &mut run.keys {
                                            row.approved = false;
                                        }
                                        cx.notify();
                                    }
                                },
                            )),
                        )
                    }),
            );
            let mut list = div()
                .id("cdp-layer-key-list")
                .flex()
                .flex_1()
                .min_h_0()
                .flex_col()
                .gap_2()
                .overflow_y_scroll();
            for (index, row) in run.keys.iter().enumerate() {
                let (detail, label) = match &row.status {
                    Ok(LayerTrust::Known) => ("Matches a saved SSH key".into(), "Read this switch"),
                    Ok(LayerTrust::New(review)) => (
                        format!("Not stored · {}", review.fingerprint()),
                        "Save verified key and read",
                    ),
                    Ok(LayerTrust::Changed {
                        presented,
                        saved,
                        replaceable,
                    }) => (
                        format!(
                            "Changed · Saved: {} · Presented: {}{}",
                            saved.join(", "),
                            presented.as_deref().unwrap_or("Unavailable"),
                            if !replaceable {
                                " · Replace in Known Hosts before retrying."
                            } else {
                                ""
                            }
                        ),
                        "Replace with verified key and read",
                    ),
                    Err(error) => (error.clone(), ""),
                };
                list = list.child(
                    div()
                        .flex()
                        .flex_col()
                        .gap_1()
                        .p_2()
                        .border_1()
                        .rounded_md()
                        .border_color(rgb(MacTheme::SEPARATOR))
                        .child(
                            div()
                                .text_sm()
                                .font_weight(FontWeight::SEMIBOLD)
                                .child(format!("{} · {}", row.name, row.ip)),
                        )
                        .child(
                            div()
                                .text_xs()
                                .text_color(rgb(MacTheme::TEXT_SECONDARY))
                                .child(detail),
                        )
                        .when(row.selectable(), |element| {
                            element.child(
                                toggle_switch(("cdp-layer-key", index), row.approved, false, label)
                                    .on_click(cx.listener(move |app, _, _, cx| {
                                        let Some(run) = app
                                            .discovery_mut()
                                            .filter(|panel| !panel.busy)
                                            .and_then(|panel| panel.cdp_layers.as_mut())
                                            .filter(|run| run.id == id && run.layer == layer)
                                        else {
                                            return;
                                        };
                                        if let Some(row) =
                                            run.keys.get_mut(index).filter(|row| row.selectable())
                                        {
                                            row.approved = !row.approved;
                                            cx.notify();
                                        }
                                    })),
                            )
                        }),
                );
            }
            body = body.child(list);
        }
        body.child(
            div()
                .flex()
                .flex_wrap()
                .items_center()
                .gap_2()
                .flex_shrink_0()
                .child(
                    AppButton::sized(
                        "cdp-finish-layer",
                        if panel.busy {
                            "Stop discovery"
                        } else if run.layer == 0 {
                            "Cancel"
                        } else {
                            "Finish with results so far"
                        },
                        ButtonVariant::Secondary,
                        ButtonSize::Sm,
                    )
                    .on_click(cx.listener(move |app, _, _, cx| {
                        if let Some(panel) = app.discovery_mut().filter(|panel| {
                            panel
                                .cdp_layers
                                .as_ref()
                                .is_some_and(|run| run.id == id && run.layer == layer)
                        }) {
                            if let Some(run) = panel.cdp_layers.as_mut() {
                                run.skipped += run.keys.len();
                            }
                            finish(panel);
                            panel.busy = false;
                            panel.issue = None;
                            cx.notify();
                        }
                    })),
                )
                .when(!panel.busy && selected > 0, |body| {
                    body.child(
                        AppButton::sized(
                            "cdp-continue-layer",
                            format!("Read {selected} selected"),
                            ButtonVariant::Primary,
                            ButtonSize::Sm,
                        )
                        .on_click(cx.listener(move |app, _, _, cx| {
                            if app
                                .discovery_mut()
                                .and_then(|panel| panel.cdp_layers.as_ref())
                                .is_some_and(|run| run.id == id && run.layer == layer)
                            {
                                app.continue_cdp_layer(cx);
                            }
                        })),
                    )
                }),
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ip(last: u8) -> IpAddr {
        IpAddr::from([192, 0, 2, last])
    }

    fn key(status: Result<LayerTrust, String>) -> KeyRow {
        KeyRow {
            ip: ip(2),
            name: "fixture".into(),
            status,
            approved: false,
        }
    }

    #[test]
    fn bulk_selection_separates_trusted_new_and_changed_keys() {
        let mut trusted = key(Ok(LayerTrust::Known));
        let mut unknown = key(Ok(LayerTrust::New(CdpHostKeyReview::fixture(ip(2)))));
        let mut changed = key(Ok(LayerTrust::Changed {
            presented: Some("SHA256:new".into()),
            saved: vec!["SHA256:old".into()],
            replaceable: false,
        }));
        let mut failed = key(Err("Unreachable".into()));
        let mut rows = [&mut trusted, &mut unknown, &mut changed, &mut failed];
        for row in &mut rows {
            row.bulk_select(false);
        }
        assert!(rows[0].approved);
        assert!(rows[1..].iter().all(|row| !row.approved));
        for row in &mut rows {
            row.bulk_select(true);
        }
        assert!(rows[1].approved);
        assert!(rows[2..]
            .iter()
            .all(|row| !row.approved && !row.selectable()));
    }

    #[test]
    fn frontier_deduplicates_cycles_and_keeps_alternate_addresses_reviewable() {
        let switch = |name: &str, management_addresses, entry_addresses| CdpSwitch {
            device_id: name.into(),
            management_addresses,
            entry_addresses,
            os_icon: None,
        };
        let seed = ip(1);
        let mut seen = BTreeSet::from([seed]);
        let items = candidates(
            vec![
                switch("seed", vec![seed], vec![]),
                switch("A", vec![ip(2)], vec![ip(2), ip(3)]),
                switch("alias", vec![ip(2)], vec![]),
                switch("no-address", vec![], vec![IpAddr::from([127, 0, 0, 1])]),
            ],
            seed,
        );
        assert_eq!(items.len(), 3);
        assert!(items[2].addresses.is_empty());
        assert_eq!(
            take_frontier(&items, &mut seen),
            (vec![(ip(2), "A".into()), (ip(3), "A".into())], false)
        );
        let next = candidates(
            vec![
                switch("A", vec![ip(2)], vec![]),
                switch("B", vec![ip(4)], vec![]),
            ],
            seed,
        );
        assert_eq!(
            take_frontier(&next, &mut seen),
            (vec![(ip(4), "B".into())], false)
        );
        assert_eq!(take_frontier(&next, &mut seen), (vec![], false));
    }
}
