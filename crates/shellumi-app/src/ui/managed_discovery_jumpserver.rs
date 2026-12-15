//! JumpServer setup → account review → asset selection → atomic vault import.
use super::*;
use shellumi_core::infrastructure::jumpserver::{
    Account, CopyError, ImportHost, Inventory, Release, Source,
};
use std::collections::{HashMap, HashSet};
use uuid::Uuid;

#[derive(Clone, Copy)]
struct Pick {
    profile: Option<usize>,
    account: Option<usize>,
}

pub(super) struct State {
    organization: Entity<TextInput>,
    reviewed_endpoint: String,
    otp: Entity<TextInput>,
    otp_required: bool,
    manual: Entity<TextInput>,
    release: Option<Release>,
    ask_release: bool,
    tls_exception: Option<String>,
    private_token: bool,
    inventory: Option<Inventory>,
    source: Option<Source>,
    reviewing_assets: bool,
    fetch_passwords: bool,
    shared: HashSet<String>,
    selected: HashMap<Uuid, Pick>,
    choices: HashMap<Uuid, Pick>,
    passwords: HashMap<Uuid, SecretString>,
    editing: Option<usize>,
    ask: HashSet<Uuid>,
}

impl State {
    pub(super) fn endpoint_changed(&mut self, value: &str) {
        if self.reviewed_endpoint != value {
            self.reviewed_endpoint = value.to_owned();
            if self
                .tls_exception
                .as_deref()
                .is_some_and(|old| old != value)
            {
                self.tls_exception = None;
            }
            if self.inventory.is_none() {
                self.release = None;
                self.ask_release = false;
            }
        }
    }

    pub(super) fn new(cx: &mut Context<Shellumi>) -> Self {
        Self {
            organization: input(cx, "Default organization"),
            reviewed_endpoint: String::new(),
            otp: cx.new(|cx| TextInput::new(cx, "", "Six-digit authenticator code").masked()),
            otp_required: false,
            manual: cx.new(|cx| TextInput::new(cx, "", "Enter a password if authorized").masked()),
            release: None,
            ask_release: false,
            tls_exception: None,
            private_token: false,
            inventory: None,
            source: None,
            reviewing_assets: false,
            fetch_passwords: false,
            shared: HashSet::new(),
            selected: HashMap::new(),
            choices: HashMap::new(),
            passwords: HashMap::new(),
            editing: None,
            ask: HashSet::new(),
        }
    }
}

fn default_pick(asset: &shellumi_core::infrastructure::jumpserver::Asset) -> Pick {
    Pick {
        profile: (asset.profiles.len() == 1).then_some(0),
        account: (asset.accounts.len() == 1).then_some(0),
    }
}

enum ReadOutcome {
    VersionRequired,
    Preview(Release, Inventory, Box<Source>),
}

impl Shellumi {
    fn jump_state_mut(&mut self) -> Option<&mut State> {
        self.discovery_mut()
            .filter(|panel| !panel.busy)?
            .jumpserver
            .as_mut()
    }

    fn read_jumpserver(&mut self, cx: &mut Context<Self>) {
        let Some(panel) = self.discovery_mut().filter(|p| !p.busy) else {
            return;
        };
        let Some(state) = &mut panel.jumpserver else {
            return;
        };
        if state.inventory.is_some() || (state.ask_release && state.release.is_none()) {
            return;
        }
        let endpoint = panel.endpoint.read(cx).value().to_owned();
        let token = SecretString::new(panel.secret.read(cx).value().to_owned());
        let skip_tls = state.tls_exception.take().as_deref() == Some(endpoint.as_str());
        let source = match Source::new(
            endpoint.trim(),
            state.organization.read(cx).value(),
            &token,
            state.private_token,
            skip_tls,
        ) {
            Ok(source) => source,
            Err(error) => return self.discovery_error(error, cx),
        };
        let chosen_release = state.release;
        let id = panel.id;
        panel.busy = true;
        panel.issue = None;
        cx.notify();
        let task = cx.background_executor().spawn(async move {
            let runtime = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .map_err(|_| "Could not start the JumpServer inventory task.")?;
            runtime.block_on(async move {
                let release = if let Some(release) = chosen_release {
                    Some(release)
                } else {
                    source.release().await?
                };
                let Some(release) = release else {
                    return Ok(ReadOutcome::VersionRequired);
                };
                let inventory = source.discover(release).await?;
                Ok::<_, String>(ReadOutcome::Preview(release, inventory, Box::new(source)))
            })
        });
        cx.spawn(async move |app, cx| {
            let result = task.await;
            let _ = app.update(cx, |app, cx| {
                let Some(panel) = app.discovery_mut().filter(|p| p.id == id) else {
                    return;
                };
                let Some(state) = &mut panel.jumpserver else {
                    return;
                };
                panel.busy = false;
                match result {
                    Ok(ReadOutcome::VersionRequired) => state.ask_release = true,
                    Ok(ReadOutcome::Preview(release, inventory, source)) => {
                        state.release = Some(release);
                        state.source = Some(*source);
                        state.inventory = Some(inventory);
                        panel.secret.update(cx, |input, cx| input.set_value("", cx));
                    }
                    Err(error) => {
                        panel.issue = Some(error);
                        tracing::warn!("JumpServer discovery did not complete");
                    }
                }
                cx.notify();
            });
        })
        .detach();
    }

    fn jump_toggle_asset(&mut self, index: usize, cx: &mut Context<Self>) {
        let Some(state) = self.jump_state_mut() else {
            return;
        };
        let Some(asset) = state
            .inventory
            .as_ref()
            .and_then(|inv| inv.assets.get(index))
        else {
            return;
        };
        let pick = state
            .choices
            .get(&asset.id)
            .copied()
            .unwrap_or_else(|| default_pick(asset));
        if state.selected.remove(&asset.id).is_none() {
            state.selected.insert(asset.id, pick);
            if pick.profile.is_none() || (pick.account.is_none() && !asset.accounts.is_empty()) {
                state.editing = Some(index);
                state.manual.update(cx, |field, cx| field.set_value("", cx));
            }
        }
        cx.notify();
    }

    fn jump_update_pick(
        &mut self,
        index: usize,
        account: bool,
        value: Option<usize>,
        cx: &mut Context<Self>,
    ) {
        let Some(state) = self.jump_state_mut() else {
            return;
        };
        let Some(asset) = state
            .inventory
            .as_ref()
            .and_then(|inv| inv.assets.get(index))
        else {
            return;
        };
        let pick = state
            .choices
            .entry(asset.id)
            .or_insert_with(|| default_pick(asset));
        if account {
            pick.account = value;
            state.manual.update(cx, |field, cx| field.set_value("", cx));
        } else {
            pick.profile = value;
        }
        if let Some(existing) = state.selected.get_mut(&asset.id) {
            *existing = *pick;
        }
        cx.notify();
    }

    fn import_jumpserver_preview(&mut self, cx: &mut Context<Self>) {
        if let Some(error) = self.managed_discovery_import_limitation() {
            return self.discovery_error(error, cx);
        }
        let Some(path) = self.active_vault_db_path() else {
            return self.discovery_error("Unlock the active vault before importing.", cx);
        };
        let active = self.current_vault_scope();
        let Some(key) = self.active_vault_keys.get(&active.vault_id).cloned() else {
            return self.discovery_error("Unlock the active vault before importing.", cx);
        };
        let Some(panel) = self.discovery_mut().filter(|p| !p.busy) else {
            return;
        };
        let Some(state) = &mut panel.jumpserver else {
            return;
        };
        let (Some(mut source), Some(inventory)) = (state.source.clone(), state.inventory.as_ref())
        else {
            return;
        };
        let group = panel.group.read(cx).value().trim().to_owned();
        if group.is_empty() || state.selected.is_empty() {
            return self.discovery_error(
                "Name the destination group and select at least one host.",
                cx,
            );
        }
        if !state.manual.read(cx).value().is_empty() {
            return self.discovery_error(
                "Apply or clear the password you typed before importing.",
                cx,
            );
        }
        let rows = inventory
            .assets
            .iter()
            .filter_map(|asset| state.selected.get(&asset.id).map(|pick| (asset, *pick)))
            .map(|(asset, pick)| {
                let (protocol, port) = pick
                    .profile
                    .and_then(|index| asset.profiles.get(index))
                    .copied()?;
                let account = pick.account.and_then(|index| asset.accounts.get(index));
                if !asset.accounts.is_empty() && account.is_none() {
                    return None;
                }
                let manual = account
                    .and_then(|account| state.passwords.get(&account.id))
                    .cloned();
                let ask = account.is_some_and(|account| state.ask.contains(&account.id));
                let shared_credential = account
                    .filter(|account| !ask && state.shared.contains(&account.credential_key))
                    .map(|account| account.credential_key.clone());
                let fetch = account
                    .filter(|account| {
                        !ask && account.password && manual.is_none() && state.fetch_passwords
                    })
                    .cloned();
                Some((
                    ImportHost {
                        asset: asset.id,
                        name: asset.name.clone(),
                        address: asset.address.clone(),
                        protocol,
                        port,
                        icon: asset.icon.clone(),
                        username: account
                            .map_or_else(|| "-".into(), |account| account.username.clone()),
                        password: if ask { None } else { manual },
                        shared_credential,
                    },
                    fetch,
                ))
            })
            .collect::<Option<Vec<_>>>();
        let Some(rows) = rows else {
            return self.discovery_error(
                "Choose a connection type and one available account for each selected asset.",
                cx,
            );
        };
        if rows.iter().any(|(row, fetch)| {
            row.shared_credential.is_some() && row.password.is_none() && fetch.is_none()
        }) {
            return self.discovery_error("Each group identity needs a password. Enter one on the selected asset, request it from JumpServer, or turn off the group identity.", cx);
        }
        let fetch = rows.iter().any(|(_, account)| account.is_some());
        let otp = if fetch && state.otp_required {
            let value = state.otp.read(cx).value();
            if value.len() != 6 || !value.bytes().all(|b| b.is_ascii_digit()) {
                return self.discovery_error(
                    "Enter the six-digit code from your JumpServer authenticator.",
                    cx,
                );
            }
            Some(SecretString::new(value.to_owned()))
        } else {
            None
        };
        state.otp.update(cx, |field, cx| field.set_value("", cx));
        panel.busy = true;
        panel.issue = None;
        panel.result = None;
        panel.imported_group = None;
        let id = panel.id;
        let imported_group = group.clone();
        cx.notify();
        let task = cx.background_executor().spawn(async move {
            let runtime = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .map_err(|_| CopyError::Failed("Could not start the JumpServer import.".into()))?;
            runtime.block_on(async move {
                if let Some(otp) = otp {
                    source.confirm_otp(&otp).await?;
                }
                let rows = source.prepare_passwords(rows).await?;
                let mut store = HostStore::open_with_key(&path, Some(&key))
                    .await
                    .map_err(|_| CopyError::Failed("Could not open the active vault.".into()))?;
                store.set_vault_id(
                    shellumi_core::VaultId::new(&active.vault_id)
                        .map_err(|_| CopyError::Failed("Invalid active vault.".into()))?,
                );
                store
                    .import_jumpserver(&source.key(), &group, &rows, &key)
                    .await
                    .map_err(|error| CopyError::Failed(error.to_string()))
            })
        });
        cx.spawn(async move |app, cx| {
            let result = task.await;
            let _ = app.update(cx, |app, cx| {
                let Some(panel) = app.discovery_mut().filter(|p| p.id == id) else { return; };
                panel.busy = false;
                match result {
                    Ok(count) => {
                        panel.result = Some(format!("Imported {count} new profiles into “{imported_group}”. Existing hosts were left unchanged."));
                        panel.imported_group = (count > 0).then_some(imported_group);
                        if let Some(state) = &mut panel.jumpserver {
                            state.inventory = None;
                            state.source = None;
                            state.passwords.clear();
                            state.selected.clear();
                        }
                        app.load_hosts(cx);
                        let scope = app.current_vault_scope();
                        if let Some(panel) = app.infra_modal.as_mut().and_then(|m| m.managed.as_mut()).filter(|p| p.id == id) {
                            panel.scope = scope;
                        }
                        app.desktop_command(shellumi_storage::desktop::Command::Refresh, cx);
                    }
                    Err(error) => {
                        let message = match error {
                            CopyError::OtpRequired => {
                                if let Some(state) = &mut panel.jumpserver { state.otp_required = true; }
                                "JumpServer requires an authenticator code to view the selected passwords. Nothing was saved.".to_owned()
                            }
                            CopyError::OtpRejected(message) => message.to_owned(),
                            CopyError::Failed(message) => message,
                        };
                        panel.issue = Some(message);
                        tracing::warn!("JumpServer import was not committed");
                    }
                }
                cx.notify();
            });
        }).detach();
    }

    pub(super) fn render_jumpserver(
        &self,
        panel: &DiscoveryPanel,
        state: &State,
        cx: &mut Context<Self>,
    ) -> gpui::Stateful<Div> {
        let mut view = div()
            .id("jumpserver-discovery")
            .flex()
            .flex_col()
            .flex_1()
            .min_h_0()
            .gap_3();
        if let Some(error) = &panel.issue {
            view = view.child(self.discovery_error_label(error.clone(), cx));
        }
        if panel.busy {
            return view.child(notice_card(
                NoticeKind::Info,
                None,
                "Working with JumpServer…",
            ));
        }
        if let Some(result) = &panel.result {
            let result = notice_card(NoticeKind::Success, None, result.clone());
            return view
                .child(result)
                .when(panel.imported_group.is_some(), |view| {
                    view.child(
                        AppButton::sized(
                            "jumpserver-open-group",
                            "Open group in Hosts",
                            ButtonVariant::Secondary,
                            ButtonSize::Sm,
                        )
                        .on_click(cx.listener(|app, _, window, cx| {
                            app.open_imported_discovery_group(window, cx)
                        })),
                    )
                })
                .child(self.jump_restart_button(cx));
        }
        let Some(inventory) = &state.inventory else {
            let endpoint = panel.endpoint.read(cx).value();
            let skip = state.tls_exception.as_deref() == Some(endpoint);
            return view.overflow_y_scroll()
                .child(discovery_section_title("JumpServer", "Read assets and account names first. Nothing is saved until you import."))
                .child(TextField::new("JumpServer HTTPS origin", panel.endpoint.clone()).required(true))
                .child(TextField::new("Organization UUID (optional)", state.organization.clone()))
                .child(PasswordField::new("JumpServer REST API token", panel.secret.clone()).required(true))
                .child(toggle_switch("jumpserver-private-token", state.private_token, "Use private token instead of Bearer").on_click(cx.listener(|app, _, _, cx| {
                    if let Some(state) = app.jump_state_mut() { state.private_token = !state.private_token; cx.notify(); }
                })))
                .child(toggle_switch("jumpserver-skip-tls", skip, "Skip TLS verification once").on_click(cx.listener(|app, _, _, cx| {
                    let Some(panel) = app.discovery_mut() else { return; };
                    let typed = panel.endpoint.read(cx).value().to_owned();
                    if https_origin_key(typed.trim(),443).is_none() { return app.discovery_error("Enter the JumpServer HTTPS origin first.", cx); }
                    let Some(state) = &mut panel.jumpserver else { return; };
                    state.tls_exception = (state.tls_exception.as_deref() != Some(typed.as_str())).then_some(typed);
                    cx.notify();
                })))
                .when(skip, |view| view.child(notice_card(NoticeKind::Warning, None, "An unverified server could intercept the API token. Install its CA if possible. Automatic password retrieval is disabled for this preview.")))
                .when(state.ask_release, |view| view.child(notice_card(NoticeKind::Info, None, "The API did not identify the installed release. Choose the version shown in JumpServer before reading inventory.")))
                .when(state.ask_release, |view| view.child(div().flex().gap_2().children([Release::V4, Release::V5].into_iter().enumerate().map(|(i, release)| {
                    AppButton::control(("jumpserver-version",i), ButtonVariant::Secondary, ButtonSize::Sm, state.release == Some(release)).child(release.label())
                        .on_click(cx.listener(move |app, _, _, cx| {
                            if let Some(state) = app.jump_state_mut() { state.release = Some(release); cx.notify(); }
                        }))
                }))))
                .child(AppButton::new("jumpserver-read", if skip { "Read without TLS verification" } else { "Read JumpServer inventory" }, ButtonVariant::Primary)
                    .on_click(cx.listener(|app, _, _, cx| app.read_jumpserver(cx))));
        };
        let weak = cx.entity().downgrade();
        let id = panel.id;
        if !state.reviewing_assets {
            let list = gpui::uniform_list(
                "jumpserver-credentials",
                inventory.credentials.len(),
                move |range, _, cx| {
                    weak.update(cx, |app, cx| {
                        let Some(panel) = app.discovery_mut().filter(|p| p.id == id) else {
                            return Vec::new();
                        };
                        let Some(state) = &panel.jumpserver else {
                            return Vec::new();
                        };
                        let Some(inventory) = &state.inventory else {
                            return Vec::new();
                        };
                        range
                            .filter_map(|i| {
                                let credential = inventory.credentials.get(i)?;
                                let bucket = credential.key.clone();
                                Some(
                                    div()
                                        .flex()
                                        .items_center()
                                        .gap_3()
                                        .px_3()
                                        .h(px(46.0))
                                        .child(div().flex_1().min_w_0().truncate().text_sm().child(
                                            format!(
                                                "{} · {} · {} assets",
                                                credential.label,
                                                credential.username,
                                                credential.usage
                                            ),
                                        ))
                                        .child(if credential.password {
                                            AppButton::control(
                                                ("jumpserver-share", i),
                                                ButtonVariant::Secondary,
                                                ButtonSize::Sm,
                                                state.shared.contains(&bucket),
                                            )
                                            .child(if state.shared.contains(&bucket) {
                                                "Group identity ✓"
                                            } else {
                                                "Create group identity"
                                            })
                                            .on_click(cx.listener(move |app, _, _, cx| {
                                                if let Some(state) = app.jump_state_mut() {
                                                    if !state.shared.remove(&bucket) {
                                                        state.shared.insert(bucket.clone());
                                                    }
                                                    cx.notify();
                                                }
                                            }))
                                            .into_any_element()
                                        } else {
                                            AppButton::disabled(
                                                "Not a password account",
                                                ButtonSize::Sm,
                                            )
                                            .into_any_element()
                                        }),
                                )
                            })
                            .collect()
                    })
                    .unwrap_or_default()
                },
            )
            .size_full();
            return view.child(discovery_section_title("Review credentials", "Usage counts distinct assets. Create an inherited identity or keep the credential on each selected host."))
                .child(format!("{} accounts or template groups · {} eligible assets", inventory.credentials.len(), inventory.assets.len()))
                .child(div().flex_1().min_h_0().overflow_hidden().child(list))
                .child(div().flex().gap_2().child(self.jump_restart_button(cx))
                    .child(AppButton::new("jumpserver-review-assets", "Choose assets", ButtonVariant::Primary)
                        .on_click(cx.listener(|app,_,_,cx| {
                            if let Some(state) = app.jump_state_mut() { state.reviewing_assets = true; cx.notify(); }
                        }))));
        }

        let query = panel.filter_value.clone();
        let visible = inventory
            .assets
            .iter()
            .enumerate()
            .filter(|(_, asset)| {
                query.is_empty()
                    || asset.name.to_lowercase().contains(&query)
                    || asset.address.to_lowercase().contains(&query)
            })
            .map(|(index, _)| index)
            .collect::<Vec<_>>();
        let list = gpui::uniform_list("jumpserver-assets", visible.len(), move |range, _, cx| {
            weak.update(cx, |app, cx| {
                let Some(panel) = app.discovery_mut().filter(|p| p.id == id) else {
                    return Vec::new();
                };
                let Some(state) = &panel.jumpserver else {
                    return Vec::new();
                };
                let Some(inventory) = &state.inventory else {
                    return Vec::new();
                };
                range
                    .filter_map(|position| {
                        let &index = visible.get(position)?;
                        let asset = inventory.assets.get(index)?;
                        let selected = state.selected.contains_key(&asset.id);
                        let pick = state
                            .choices
                            .get(&asset.id)
                            .copied()
                            .unwrap_or_else(|| default_pick(asset));
                        let account = pick.account.and_then(|index| asset.accounts.get(index));
                        let account_status = account.map_or_else(
                            || {
                                if asset.accounts.is_empty() {
                                    "Ask when connecting".into()
                                } else {
                                    "Choose an account".into()
                                }
                            },
                            |account| account.name.clone(),
                        );
                        Some(
                            div()
                                .flex()
                                .items_center()
                                .gap_2()
                                .px_3()
                                .h(px(44.0))
                                .child(
                                    AppButton::control(
                                        ("jumpserver-asset-select", index),
                                        ButtonVariant::Secondary,
                                        ButtonSize::Sm,
                                        selected,
                                    )
                                    .child(if selected { "Selected" } else { "Select" })
                                    .on_click(cx.listener(
                                        move |app, _, _, cx| app.jump_toggle_asset(index, cx),
                                    )),
                                )
                                .child(
                                    div()
                                        .flex_1()
                                        .min_w_0()
                                        .truncate()
                                        .text_sm()
                                        .child(format!("{} · {}", asset.name, asset.address)),
                                )
                                .child(
                                    AppButton::sized(
                                        ("jumpserver-asset-edit", index),
                                        account_status,
                                        ButtonVariant::Secondary,
                                        ButtonSize::Sm,
                                    )
                                    .on_click(cx.listener(
                                        move |app, _, _, cx| {
                                            if let Some(state) = app.jump_state_mut() {
                                                state.editing =
                                                    (state.editing != Some(index)).then_some(index);
                                                state.manual.update(cx, |field, cx| {
                                                    field.set_value("", cx)
                                                });
                                                cx.notify();
                                            }
                                        },
                                    )),
                                ),
                        )
                    })
                    .collect()
            })
            .unwrap_or_default()
        })
        .size_full();
        view = view
            .child(discovery_section_title(
                "Choose assets",
                "Choose a connection profile and one account for each host you want to import.",
            ))
            .child(TextField::new("Filter assets", panel.filter.clone()))
            .child(
                div()
                    .flex()
                    .gap_2()
                    .items_center()
                    .child(format!("{} selected", state.selected.len()))
                    .child(
                        AppButton::sized(
                            "jumpserver-select-ready",
                            "Select unambiguous results",
                            ButtonVariant::Secondary,
                            ButtonSize::Sm,
                        )
                        .on_click(cx.listener(|app, _, _, cx| {
                            let Some(panel) = app.discovery_mut() else {
                                return;
                            };
                            let Some(state) = &mut panel.jumpserver else {
                                return;
                            };
                            let Some(inventory) = &state.inventory else {
                                return;
                            };
                            for asset in &inventory.assets {
                                if !asset.name.to_lowercase().contains(&panel.filter_value)
                                    && !asset.address.to_lowercase().contains(&panel.filter_value)
                                {
                                    continue;
                                }
                                let pick = state
                                    .choices
                                    .get(&asset.id)
                                    .copied()
                                    .unwrap_or_else(|| default_pick(asset));
                                if pick.profile.is_some()
                                    && (asset.accounts.is_empty() || pick.account.is_some())
                                {
                                    state.selected.insert(asset.id, pick);
                                }
                            }
                            cx.notify();
                        })),
                    )
                    .child(
                        AppButton::sized(
                            "jumpserver-select-none",
                            "Select none",
                            ButtonVariant::Secondary,
                            ButtonSize::Sm,
                        )
                        .on_click(cx.listener(|app, _, _, cx| {
                            if let Some(state) = app.jump_state_mut() {
                                state.selected.clear();
                                cx.notify();
                            }
                        })),
                    ),
            )
            .child(div().flex_1().min_h_0().overflow_hidden().child(list));
        if let Some(index) = state.editing {
            if let Some(asset) = inventory.assets.get(index) {
                let pick = state
                    .choices
                    .get(&asset.id)
                    .copied()
                    .unwrap_or_else(|| default_pick(asset));
                let mut editor = div()
                    .id("jumpserver-asset-options")
                    .max_h(px(185.0))
                    .overflow_y_scroll()
                    .flex()
                    .flex_col()
                    .gap_2()
                    .p_2()
                    .child(asset.name.clone());
                let mut profiles = div().flex().flex_wrap().gap_2();
                for (i, (protocol, port)) in asset.profiles.iter().enumerate() {
                    profiles = profiles.child(
                        AppButton::control(
                            ("jumpserver-protocol", i),
                            ButtonVariant::Secondary,
                            ButtonSize::Sm,
                            pick.profile == Some(i),
                        )
                        .child(format!(
                            "{} · {port}",
                            protocol.as_str().to_ascii_uppercase()
                        ))
                        .on_click(cx.listener(move |app, _, _, cx| {
                            app.jump_update_pick(index, false, Some(i), cx)
                        })),
                    );
                }
                editor = editor.child(profiles);
                for (i, account) in asset.accounts.iter().enumerate() {
                    editor = editor.child(
                        combo_box_option(
                            ("jumpserver-account", i),
                            format!("{} · {}", account.name, account.username),
                            pick.account == Some(i),
                        )
                        .on_click(cx.listener(move |app, _, _, cx| {
                            app.jump_update_pick(index, true, Some(i), cx)
                        })),
                    );
                }
                if let Some(account) = pick.account.and_then(|i| asset.accounts.get(i)) {
                    editor = editor.child(self.jump_password_editor(state, account, cx));
                }
                view = view.child(editor);
            }
        }
        if let Some(limitation) = self.managed_discovery_import_limitation() {
            view = view.child(notice_card(NoticeKind::Warning, None, limitation));
        }
        view.child(TextField::new("Destination group", panel.group.clone()).required(true))
            .when(
                state
                    .source
                    .as_ref()
                    .is_some_and(Source::can_request_passwords),
                |view| {
                    view.child(
                        toggle_switch(
                            "jumpserver-fetch-passwords",
                            state.fetch_passwords,
                            "Request passwords for selected accounts",
                        )
                        .on_click(cx.listener(|app, _, _, cx| {
                            if let Some(state) = app.jump_state_mut() {
                                state.fetch_passwords = !state.fetch_passwords;
                                if !state.fetch_passwords {
                                    state.otp_required = false;
                                    state.otp.update(cx, |field, cx| field.set_value("", cx));
                                }
                                cx.notify();
                            }
                        })),
                    )
                },
            )
            .when(state.fetch_passwords, |view| view.child(div().text_xs()
                .text_color(rgb(MacTheme::TEXT_SECONDARY))
                .child("Passwords are copied into this vault. Direct connections do not use JumpServer’s rotation or session auditing.")))
            .when(state.otp_required && state.fetch_passwords, |view| {
                view.child(
                    PasswordField::new("JumpServer authenticator code", state.otp.clone())
                        .required(true),
                )
            })
            .child(
                div()
                    .flex()
                    .gap_2()
                    .child(
                        AppButton::sized(
                            "jumpserver-back-review",
                            "Back to credentials",
                            ButtonVariant::Secondary,
                            ButtonSize::Sm,
                        )
                        .on_click(cx.listener(|app, _, _, cx| {
                            if let Some(state) = app
                                .jump_state_mut()
                                .filter(|state| state.manual.read(cx).value().is_empty())
                            {
                                state.reviewing_assets = false;
                                cx.notify();
                            } else {
                                app.discovery_error(
                                    "Apply or clear the password you typed first.",
                                    cx,
                                );
                            }
                        })),
                    )
                    .child(
                        AppButton::new(
                            "jumpserver-import",
                            "Import selected hosts",
                            ButtonVariant::Primary,
                        )
                        .on_click(cx.listener(|app, _, _, cx| app.import_jumpserver_preview(cx))),
                    ),
            )
    }

    fn jump_password_editor(
        &self,
        state: &State,
        account: &Account,
        cx: &mut Context<Self>,
    ) -> Div {
        let id = account.id;
        div()
            .flex()
            .flex_col()
            .gap_2()
            .when(account.password, |row| {
                row.child(PasswordField::new(
                    "Optional password",
                    state.manual.clone(),
                ))
                .child(
                    AppButton::sized(
                        "jumpserver-apply-password",
                        if state.passwords.contains_key(&id) {
                            "Replace entered password"
                        } else {
                            "Use entered password"
                        },
                        ButtonVariant::Secondary,
                        ButtonSize::Sm,
                    )
                    .on_click(cx.listener(move |app, _, _, cx| {
                        let Some(state) = app.jump_state_mut() else {
                            return;
                        };
                        let password = state.manual.read(cx).value();
                        if password.len() > 4096
                            || !shellumi_core::connection::is_askpass_secret_supported(password)
                        {
                            return app.discovery_error(
                                "Enter a nonempty supported password, at most 4096 bytes.",
                                cx,
                            );
                        }
                        state
                            .passwords
                            .insert(id, SecretString::new(password.to_owned()));
                        state.ask.remove(&id);
                        state.manual.update(cx, |input, cx| input.set_value("", cx));
                        cx.notify();
                    })),
                )
            })
            .child(
                toggle_switch(
                    "jumpserver-ask-password",
                    state.ask.contains(&id),
                    "Ask when connecting for this account",
                )
                .on_click(cx.listener(move |app, _, _, cx| {
                    if let Some(state) = app.jump_state_mut() {
                        if !state.ask.remove(&id) {
                            state.ask.insert(id);
                            state.passwords.remove(&id);
                            state.manual.update(cx, |input, cx| input.set_value("", cx));
                        }
                        cx.notify();
                    }
                })),
            )
    }

    fn jump_restart_button(&self, cx: &mut Context<Self>) -> gpui::Stateful<Div> {
        AppButton::sized(
            "jumpserver-start-over",
            "Start over",
            ButtonVariant::Secondary,
            ButtonSize::Sm,
        )
        .on_click(cx.listener(|app, _, _, cx| {
            if let Some(panel) = app.discovery_mut().filter(|panel| !panel.busy) {
                panel.reset_preview(cx);
                panel.jumpserver = Some(State::new(cx));
                cx.notify();
            }
        }))
    }
}
