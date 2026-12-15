//! JumpServer setup → account review → asset selection → atomic vault import.
use super::*;
use crate::ui::components::otp::Otp;
use shellumi_core::infrastructure::jumpserver::{
    group_matching_passwords, sign_in, Account, CopyError, ImportHost, Inventory, LoginChallenge,
    PasswordComparison, Release, SignIn, Source,
};
use shellumi_ui::components::form::{checkbox_control, inline_toggle_switch};
use std::collections::{BTreeMap, HashMap, HashSet};
use uuid::Uuid;

pub(super) const JUMPSERVER_WIDTH: f32 = 780.0;
const JUMPSERVER_FIELD_WIDTH: f32 = 480.0;
const JUMPSERVER_ACTION_WIDTH: f32 = 154.0;

fn jumpserver_field() -> Div {
    div()
        .w_full()
        .max_w(px(JUMPSERVER_FIELD_WIDTH))
        .flex_shrink_0()
}

fn jumpserver_review_row() -> Div {
    div()
        .w_full()
        .min_w_0()
        .h(px(48.0))
        .flex()
        .items_center()
        .gap_3()
        .px_3()
        .border_b_1()
        .border_color(rgb(MacTheme::SEPARATOR))
}

fn jumpserver_row_label(title: String, detail: String) -> Div {
    div()
        .flex_1()
        .min_w_0()
        .flex()
        .flex_col()
        .child(
            div()
                .truncate()
                .text_sm()
                .font_weight(FontWeight::SEMIBOLD)
                .child(title),
        )
        .child(
            div()
                .truncate()
                .text_xs()
                .text_color(rgb(MacTheme::TEXT_SECONDARY))
                .child(detail),
        )
}

struct CredentialReview {
    representative: usize,
    title: String,
    asset_count: usize,
    records: usize,
    search_text: String,
}

fn credential_review(inventory: &Inventory) -> Vec<CredentialReview> {
    // This is a display grouping only. It never allows sharing a password.
    let mut candidates: BTreeMap<(&str, bool), Vec<usize>> = BTreeMap::new();
    for (index, credential) in inventory.credentials.iter().enumerate() {
        candidates
            .entry((&credential.username, credential.password))
            .or_default()
            .push(index);
    }
    let mut asset_ids = HashMap::<(&str, bool), HashSet<Uuid>>::new();
    for asset in &inventory.assets {
        for account in &asset.accounts {
            asset_ids
                .entry((&account.username, account.password))
                .or_default()
                .insert(asset.id);
        }
    }
    let mut groups = candidates
        .into_iter()
        .map(|(key, records)| {
            let representative = records[0];
            let credential = &inventory.credentials[representative];
            let mut search_text = credential.username.to_lowercase();
            for index in &records {
                search_text.push('\n');
                search_text.push_str(&inventory.credentials[*index].label.to_lowercase());
            }
            CredentialReview {
                representative,
                title: if records.len() > 1 {
                    credential.username.clone()
                } else {
                    credential.label.clone()
                },
                asset_count: asset_ids.get(&key).map_or(credential.usage, HashSet::len),
                records: records.len(),
                search_text,
            }
        })
        .collect::<Vec<_>>();
    groups.sort_by(|a, b| {
        b.asset_count
            .cmp(&a.asset_count)
            .then(a.title.cmp(&b.title))
    });
    groups
}

fn jumpserver_asset_matches(
    asset: &shellumi_core::infrastructure::jumpserver::Asset,
    query: &str,
) -> bool {
    query.is_empty()
        || asset.name.to_lowercase().contains(query)
        || asset.address.to_lowercase().contains(query)
        || asset
            .icon
            .as_deref()
            .and_then(shellumi_core::host_logo::label)
            .is_some_and(|label| label.to_lowercase().contains(query))
}

#[derive(Clone, Copy)]
struct Pick {
    profile: Option<usize>,
    account: Option<usize>,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum ImportPassword {
    Saved,
    Request,
    Ask,
    NeedsVerifiedTls,
}

fn import_password(
    has_password_account: bool,
    supplied: bool,
    ask: bool,
    verified: bool,
) -> ImportPassword {
    if ask {
        ImportPassword::Ask
    } else if supplied {
        ImportPassword::Saved
    } else if !has_password_account {
        ImportPassword::Ask
    } else if verified {
        ImportPassword::Request
    } else {
        ImportPassword::NeedsVerifiedTls
    }
}

#[derive(Default)]
struct ImportPasswordCounts {
    saved: usize,
    requested: usize,
    ask: usize,
    blocked: usize,
}

pub(super) struct State {
    organization: Entity<TextInput>,
    username: Entity<TextInput>,
    login_otp: Otp,
    login_challenge: Option<Box<LoginChallenge>>,
    use_token: bool,
    reviewed_endpoint: String,
    otp: Otp,
    otp_required: bool,
    compare_otp: Otp,
    compare_otp_required: bool,
    comparing_passwords: bool,
    exact_review: Option<PasswordComparison>,
    asset_index: HashMap<Uuid, usize>,
    manual: Entity<TextInput>,
    release: Option<Release>,
    ask_release: bool,
    tls_exception: Option<String>,
    private_token: bool,
    inventory: Option<Inventory>,
    credential_asset_names: HashMap<String, String>,
    credential_filter: Entity<TextInput>,
    credential_review: Vec<CredentialReview>,
    group_exact: bool,
    source: Option<Source>,
    reviewing_assets: bool,
    shared: HashSet<String>,
    selected: HashMap<Uuid, Pick>,
    choices: HashMap<Uuid, Pick>,
    passwords: HashMap<Uuid, SecretString>,
    editing: Option<usize>,
    ask: HashSet<Uuid>,
    #[cfg(feature = "monitoring-acceptance")]
    layout: LayoutProbe,
}

#[cfg(feature = "monitoring-acceptance")]
#[derive(Default)]
struct LayoutProbe {
    token_switch: gpui::ScrollHandle,
    review_list: gpui::ScrollHandle,
    action: [gpui::ScrollHandle; 2],
}

impl State {
    fn import_password(&self, account: Option<&Account>, verified: bool) -> ImportPassword {
        import_password(
            account.is_some_and(|account| account.password),
            account.is_some_and(|account| self.passwords.contains_key(&account.id)),
            account.is_some_and(|account| self.ask.contains(&account.id)),
            verified,
        )
    }

    fn import_password_counts(
        &self,
        inventory: &Inventory,
        verified: bool,
    ) -> ImportPasswordCounts {
        let mut counts = ImportPasswordCounts::default();
        for asset in &inventory.assets {
            let Some(pick) = self.selected.get(&asset.id) else {
                continue;
            };
            let account = pick.account.and_then(|index| asset.accounts.get(index));
            if pick.profile.is_none() || (!asset.accounts.is_empty() && account.is_none()) {
                continue;
            }
            match self.import_password(account, verified) {
                ImportPassword::Saved => counts.saved += 1,
                ImportPassword::Request => counts.requested += 1,
                ImportPassword::Ask => counts.ask += 1,
                ImportPassword::NeedsVerifiedTls => counts.blocked += 1,
            }
        }
        counts
    }

    fn grouping_switch(&self, cx: &mut Context<Shellumi>) -> Div {
        div().flex().flex_col().items_start().flex_shrink_0()
            .child(inline_toggle_switch("jumpserver-group-matching", self.group_exact, "Group matching usernames and passwords")
                .on_click(cx.listener(|app, _, _, cx| {
                    if let Some(state) = app.jump_state_mut() {
                        state.group_exact = !state.group_exact;
                        cx.notify();
                    }
                })))
            .child(div().text_xs().text_color(rgb(MacTheme::TEXT_SECONDARY))
                .child("During import, groups exact matches among the selected assets. Different passwords stay host-specific."))
    }

    fn auth_mode_switch(&self) -> gpui::Stateful<Div> {
        let control = inline_toggle_switch(
            "jumpserver-use-token",
            self.use_token,
            "Use an API token instead",
        );
        #[cfg(feature = "monitoring-acceptance")]
        let control = control.track_scroll(&self.layout.token_switch);
        control
    }

    fn review_list(&self) -> gpui::Stateful<Div> {
        let review = div()
            .id("jumpserver-review-list")
            .w_full()
            .flex_1()
            .min_h(px(112.0))
            .overflow_hidden()
            .border_1()
            .rounded_md()
            .border_color(rgb(MacTheme::SEPARATOR))
            .bg(rgb(MacTheme::SURFACE));
        #[cfg(feature = "monitoring-acceptance")]
        let review = review.track_scroll(&self.layout.review_list);
        review
    }

    fn row_action(&self, index: usize) -> gpui::Stateful<Div> {
        let action = div()
            .id(("jumpserver-row-action", index))
            .w(px(JUMPSERVER_ACTION_WIDTH))
            .flex_shrink_0();
        #[cfg(feature = "monitoring-acceptance")]
        let action = action.when_some(self.layout.action.get(index), |action, bounds| {
            action.track_scroll(bounds)
        });
        action
    }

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
                self.source = None;
                self.login_challenge = None;
                self.release = None;
                self.ask_release = false;
            }
        }
    }

    pub(super) fn has_inventory(&self) -> bool {
        self.inventory.is_some()
    }

    pub(super) fn new(cx: &mut Context<Shellumi>) -> Self {
        let credential_filter = input(cx, "Search account name or username");
        cx.observe(&credential_filter, |_, _, cx| cx.notify())
            .detach();
        Self {
            organization: input(cx, "Default organization"),
            username: input(cx, "JumpServer username"),
            login_otp: Otp::new(cx),
            login_challenge: None,
            use_token: false,
            reviewed_endpoint: String::new(),
            otp: Otp::new(cx),
            otp_required: false,
            compare_otp: Otp::new(cx),
            compare_otp_required: false,
            comparing_passwords: false,
            exact_review: None,
            asset_index: HashMap::new(),
            manual: cx.new(|cx| TextInput::new(cx, "", "Enter a password if authorized").masked()),
            release: None,
            ask_release: false,
            tls_exception: None,
            private_token: false,
            inventory: None,
            credential_asset_names: HashMap::new(),
            credential_filter,
            credential_review: Vec::new(),
            group_exact: true,
            source: None,
            reviewing_assets: false,
            shared: HashSet::new(),
            selected: HashMap::new(),
            choices: HashMap::new(),
            passwords: HashMap::new(),
            editing: None,
            ask: HashSet::new(),
            #[cfg(feature = "monitoring-acceptance")]
            layout: LayoutProbe::default(),
        }
    }
}

fn jumpserver_password_error(error: CopyError) -> String {
    match error {
        CopyError::OtpRequired => {
            "JumpServer requires an authenticator code to view these passwords.".into()
        }
        CopyError::OtpRejected(message) => message.into(),
        CopyError::Reauthenticate => {
            "JumpServer authorization expired or was rejected. Start over and sign in again.".into()
        }
        CopyError::RateLimited => {
            "JumpServer rate-limited password access. Wait before retrying.".into()
        }
        CopyError::Unavailable => {
            "JumpServer stopped responding to password requests. No passwords were saved.".into()
        }
        CopyError::Failed(message) => message,
    }
}

fn default_pick(asset: &shellumi_core::infrastructure::jumpserver::Asset) -> Pick {
    Pick {
        profile: (asset.profiles.len() == 1).then_some(0),
        account: (asset.accounts.len() == 1).then_some(0),
    }
}

enum ReadOutcome {
    VersionRequired(Box<Source>),
    LoginOtp(Box<LoginChallenge>),
    Preview(Release, Inventory, Box<Source>),
}

enum AuthInput {
    Ready(Box<Source>),
    Otp(Box<LoginChallenge>, SecretString),
    Password {
        endpoint: String,
        organization: String,
        username: String,
        password: SecretString,
    },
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
        let endpoint = panel.endpoint.read(cx).value().trim().to_owned();
        let organization = state.organization.read(cx).value().to_owned();
        let auth = if let Some(source) = state.source.take() {
            AuthInput::Ready(Box::new(source))
        } else if let Some(challenge) = state.login_challenge.take() {
            let Some(otp) = state.login_otp.code(cx) else {
                state.login_challenge = Some(challenge);
                return self.discovery_error(
                    "Enter the six-digit code from your JumpServer authenticator.",
                    cx,
                );
            };
            state.login_otp.clear(cx);
            AuthInput::Otp(challenge, otp)
        } else if state.use_token {
            let token = SecretString::new(panel.secret.read(cx).value().to_owned());
            let skip_tls =
                state.tls_exception.take().as_deref() == Some(panel.endpoint.read(cx).value());
            let source = match Source::new(
                &endpoint,
                &organization,
                &token,
                state.private_token,
                skip_tls,
            ) {
                Ok(source) => source,
                Err(error) => return self.discovery_error(error, cx),
            };
            panel.secret.update(cx, |input, cx| input.clear_secret(cx));
            AuthInput::Ready(Box::new(source))
        } else {
            let password = SecretString::new(panel.secret.read(cx).value().to_owned());
            panel.secret.update(cx, |input, cx| input.clear_secret(cx));
            AuthInput::Password {
                endpoint,
                organization,
                username: state.username.read(cx).value().to_owned(),
                password,
            }
        };
        let chosen_release = if state.ask_release {
            state.release
        } else {
            None
        };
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
                let source = match auth {
                    AuthInput::Ready(source) => source,
                    AuthInput::Otp(challenge, otp) => challenge.complete(&otp).await?,
                    AuthInput::Password {
                        endpoint,
                        organization,
                        username,
                        password,
                    } => match sign_in(&endpoint, &organization, &username, &password).await? {
                        SignIn::Authorized(source) => source,
                        SignIn::NeedOtp(challenge) => return Ok(ReadOutcome::LoginOtp(challenge)),
                    },
                };
                let release = if let Some(release) = chosen_release {
                    Some(release)
                } else {
                    source.release().await?
                };
                let Some(release) = release else {
                    return Ok(ReadOutcome::VersionRequired(source));
                };
                let inventory = source.discover(release).await?;
                Ok::<_, String>(ReadOutcome::Preview(release, inventory, source))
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
                    Ok(ReadOutcome::LoginOtp(challenge)) => state.login_challenge = Some(challenge),
                    Ok(ReadOutcome::VersionRequired(source)) => {
                        state.release = None;
                        state.source = Some(*source);
                        state.ask_release = true;
                    }
                    Ok(ReadOutcome::Preview(release, inventory, source)) => {
                        state.ask_release = false;
                        state.release = Some(release);
                        state.source = Some(*source);
                        let single_use: HashSet<_> = inventory
                            .credentials
                            .iter()
                            .filter(|credential| credential.usage == 1)
                            .map(|credential| credential.key.as_str())
                            .collect();
                        state.credential_asset_names = inventory
                            .assets
                            .iter()
                            .flat_map(|asset| {
                                asset
                                    .accounts
                                    .iter()
                                    .filter(|account| {
                                        single_use.contains(account.credential_key.as_str())
                                    })
                                    .map(|account| {
                                        (account.credential_key.clone(), asset.name.clone())
                                    })
                            })
                            .collect();
                        state.credential_review = credential_review(&inventory);
                        state.asset_index = inventory
                            .assets
                            .iter()
                            .enumerate()
                            .map(|(index, asset)| (asset.id, index))
                            .collect();
                        state.inventory = Some(inventory);
                        panel.secret.update(cx, |input, cx| input.set_value("", cx));
                    }
                    Err(error) => {
                        // A new sign-in must detect its own release, not reuse a choice
                        // from a previous authenticated session.
                        state.ask_release = false;
                        state.release = None;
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
        let needs_configuration =
            pick.profile.is_none() || (pick.account.is_none() && !asset.accounts.is_empty());
        if !state.selected.contains_key(&asset.id)
            && needs_configuration
            && state.editing != Some(index)
            && !state.manual.read(cx).value().is_empty()
        {
            return self.discovery_error("Apply or clear the entered password first.", cx);
        }
        if state.selected.remove(&asset.id).is_none() {
            state.selected.insert(asset.id, pick);
            if needs_configuration && state.editing != Some(index) {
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

    fn compare_jumpserver_credentials(&mut self, cx: &mut Context<Self>) {
        let Some(panel) = self.discovery_mut().filter(|panel| !panel.busy) else {
            return;
        };
        let Some(state) = panel
            .jumpserver
            .as_mut()
            .filter(|state| !state.reviewing_assets)
        else {
            return;
        };
        let (Some(mut source), Some(inventory)) = (state.source.clone(), &state.inventory) else {
            return;
        };
        if !source.can_request_passwords() {
            return self.discovery_error(
                "Password comparison requires a trusted JumpServer certificate.",
                cx,
            );
        }
        let otp = if state.compare_otp_required {
            let Some(code) = state.compare_otp.code(cx) else {
                return self
                    .discovery_error("Enter the six-digit JumpServer authenticator code.", cx);
            };
            Some(code)
        } else {
            None
        };
        let accounts = inventory
            .assets
            .iter()
            .flat_map(|asset| {
                asset
                    .accounts
                    .iter()
                    .filter(|account| account.password)
                    .cloned()
            })
            .collect();
        state.compare_otp.clear(cx);
        state.exact_review = None;
        state.comparing_passwords = true;
        let id = panel.id;
        panel.busy = true;
        panel.issue = None;
        cx.notify();
        let task = cx.background_executor().spawn(async move {
            let runtime = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .map_err(|_| CopyError::Failed("Could not start password comparison.".into()))?;
            runtime.block_on(async move {
                if let Some(otp) = otp {
                    source.confirm_otp(&otp).await?;
                }
                let comparison = source.compare_discovered_passwords(accounts).await?;
                Ok::<_, CopyError>((comparison, source))
            })
        });
        cx.spawn(async move |app, cx| {
            let result = task.await;
            let _ = app.update(cx, |app, cx| {
                let Some(panel) = app.discovery_mut().filter(|panel| panel.id == id) else {
                    return;
                };
                let Some(state) = &mut panel.jumpserver else {
                    return;
                };
                panel.busy = false;
                state.comparing_passwords = false;
                match result {
                    Ok((comparison, source)) => {
                        state.source = Some(source);
                        state.exact_review = Some(comparison);
                        state.compare_otp_required = false;
                    }
                    Err(CopyError::OtpRequired) => {
                        state.compare_otp_required = true;
                    }
                    Err(error) => {
                        panel.issue = Some(jumpserver_password_error(error));
                        tracing::warn!("JumpServer password comparison did not finish");
                    }
                }
                cx.notify();
            });
        })
        .detach();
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
        let verified = source.can_request_passwords();
        if state.import_password_counts(inventory, verified).blocked > 0 {
            return self.discovery_error(
                "Reading JumpServer passwords requires verified HTTPS. Reconnect with a trusted certificate or configure the affected accounts to enter a password or Ask when connecting.",
                cx,
            );
        }
        let group_exact = state.group_exact;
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
                    .filter(|account| {
                        !group_exact && !ask && state.shared.contains(&account.credential_key)
                    })
                    .map(|account| account.credential_key.clone());
                let fetch = account
                    .filter(|account| {
                        state.import_password(Some(account), verified) == ImportPassword::Request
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
            let Some(code) = state.otp.code(cx) else {
                return self.discovery_error(
                    "Enter the six-digit code from your JumpServer authenticator.",
                    cx,
                );
            };
            Some(code)
        } else {
            None
        };
        state.otp.clear(cx);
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
                let mut rows = source.prepare_passwords(rows).await?;
                let matched = if group_exact {
                    group_matching_passwords(&mut rows)
                } else {
                    0
                };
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
                    .map(|count| (count, matched))
                    .map_err(|error| CopyError::Failed(error.to_string()))
            })
        });
        cx.spawn(async move |app, cx| {
            let result = task.await;
            let _ = app.update(cx, |app, cx| {
                let Some(panel) = app.discovery_mut().filter(|p| p.id == id) else { return; };
                panel.busy = false;
                match result {
                    Ok((count, matched)) => {
                        let grouping = if matched == 1 {
                            " One set of matching credentials was found in the selection.".to_owned()
                        } else if matched > 1 {
                            format!(" {matched} sets of matching credentials were found in the selection.")
                        } else {
                            String::new()
                        };
                        panel.result = Some(format!("Imported {count} new profiles into “{imported_group}”. Existing hosts were left unchanged.{grouping}"));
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
                            error => jumpserver_password_error(error),
                        };
                        panel.issue = Some(message);
                        tracing::warn!("JumpServer import was not committed");
                    }
                }
                cx.notify();
            });
        }).detach();
    }

    fn jumpserver_compared_list(
        &self,
        comparison: &PasswordComparison,
        panel: &DiscoveryPanel,
        state: &State,
        cx: &mut Context<Self>,
    ) -> gpui::AnyElement {
        let query = state
            .credential_filter
            .read(cx)
            .value()
            .trim()
            .to_lowercase();
        let visible = comparison
            .groups
            .iter()
            .enumerate()
            .filter(|(_, group)| query.is_empty() || group.username.to_lowercase().contains(&query))
            .map(|(index, _)| index)
            .collect::<Vec<_>>();
        let count = visible.len();
        if count == 0 {
            return div()
                .p_3()
                .text_sm()
                .child("No verified credentials match this view.")
                .into_any_element();
        }
        let weak = cx.entity().downgrade();
        let id = panel.id;
        gpui::uniform_list(
            "jumpserver-verified-credentials",
            count,
            move |range, _, cx| {
                weak.update(cx, |app, _| {
                    let Some(state) = app
                        .discovery_mut()
                        .filter(|panel| panel.id == id)
                        .and_then(|panel| panel.jumpserver.as_ref())
                    else {
                        return Vec::new();
                    };
                    let (Some(comparison), Some(inventory)) =
                        (&state.exact_review, &state.inventory)
                    else {
                        return Vec::new();
                    };
                    range
                        .filter_map(|position| {
                            let group = comparison.groups.get(*visible.get(position)?)?;
                            let examples = group
                                .assets
                                .iter()
                                .take(2)
                                .filter_map(|asset| {
                                    state
                                        .asset_index
                                        .get(asset)
                                        .and_then(|index| inventory.assets.get(*index))
                                })
                                .map(|asset| asset.name.as_str())
                                .collect::<Vec<_>>()
                                .join(", ");
                            let names = if group.assets.len() > 2 {
                                format!("{examples} …")
                            } else {
                                examples
                            };
                            let description = if group.account_count == 1 {
                                names
                            } else {
                                format!("{} matching accounts · {names}", group.account_count)
                            };
                            let count = if group.assets.len() == 1 {
                                "1 asset".to_owned()
                            } else {
                                format!("{} assets", group.assets.len())
                            };
                            Some(
                                jumpserver_review_row()
                                    .child(jumpserver_row_label(
                                        group.username.clone(),
                                        description,
                                    ))
                                    .child(
                                        state.row_action(position).child(
                                            div()
                                                .text_xs()
                                                .text_color(rgb(MacTheme::TEXT_SECONDARY))
                                                .child(count),
                                        ),
                                    ),
                            )
                        })
                        .collect()
                })
                .unwrap_or_default()
            },
        )
        .size_full()
        .into_any_element()
    }

    pub(super) fn render_jumpserver(
        &self,
        panel: &DiscoveryPanel,
        state: &State,
        cx: &mut Context<Self>,
    ) -> gpui::Stateful<Div> {
        let mut view = div()
            .id("jumpserver-discovery")
            .w_full()
            .min_w_0()
            .flex()
            .flex_col()
            .flex_1()
            .min_h_0()
            .gap_3()
            .overflow_y_scroll();
        if let Some(error) = &panel.issue {
            view = view.child(self.discovery_error_label(error.clone(), cx));
        }
        if panel.busy {
            return view.child(notice_card(
                NoticeKind::Info,
                None,
                if state.comparing_passwords {
                    "Comparing authorized JumpServer passwords…"
                } else {
                    "Working with JumpServer…"
                },
            ));
        }
        if let Some(result) = &panel.result {
            let result = notice_card(NoticeKind::Success, None, result.clone());
            return view.child(result).child(
                div()
                    .flex()
                    .flex_wrap()
                    .items_center()
                    .gap_2()
                    .when(panel.imported_group.is_some(), |row| {
                        row.child(
                            AppButton::sized(
                                "jumpserver-open-group",
                                "Open group in Hosts",
                                ButtonVariant::Secondary,
                                ButtonSize::Sm,
                            )
                            .on_click(cx.listener(
                                |app, _, window, cx| app.open_imported_discovery_group(window, cx),
                            )),
                        )
                    })
                    .child(self.jump_restart_button(cx)),
            );
        }
        let Some(inventory) = &state.inventory else {
            let endpoint = panel.endpoint.read(cx).value();
            let skip = state.tls_exception.as_deref() == Some(endpoint);
            return view
                .when(state.source.is_none() && state.login_challenge.is_none(), |view| view
                    .child(jumpserver_field().child(
                        TextField::new("JumpServer HTTPS origin", panel.endpoint.clone()).required(true),
                    ))
                    .child(div().w_full().flex_shrink_0().flex().flex_wrap().gap_3()
                        .child(div().flex_1().min_w(px(190.0)).child(
                            TextField::new("Organization UUID (optional)", state.organization.clone()),
                        ))
                        .when(!state.use_token, |row| row.child(div().flex_1().min_w(px(190.0)).child(
                            TextField::new("JumpServer username", state.username.clone()).required(true),
                        )))
                        .child(div().flex_1().min_w(px(190.0)).child(
                            PasswordField::new(
                                if state.use_token { "JumpServer REST API token" } else { "JumpServer password" },
                                panel.secret.clone(),
                            ).required(true),
                        )))
                    .child(state.auth_mode_switch().on_click(cx.listener(|app, _, _, cx| {
                        let Some(panel) = app.discovery_mut() else { return; };
                        let Some(state) = &mut panel.jumpserver else { return; };
                        state.use_token = !state.use_token;
                        state.tls_exception = None;
                        panel.secret.update(cx, |input, cx| input.clear_secret(cx));
                        cx.notify();
                    }))))
                .when(state.use_token && state.source.is_none() && state.login_challenge.is_none(), |view| view
                    .child(inline_toggle_switch("jumpserver-private-token", state.private_token, "Use private token instead of Bearer").on_click(cx.listener(|app, _, _, cx| {
                        if let Some(state) = app.jump_state_mut() { state.private_token = !state.private_token; cx.notify(); }
                    })))
                    .child(inline_toggle_switch("jumpserver-skip-tls", skip, "Skip TLS verification once").on_click(cx.listener(|app, _, _, cx| {
                        let Some(panel) = app.discovery_mut() else { return; };
                        let typed = panel.endpoint.read(cx).value().to_owned();
                        if https_origin_key(typed.trim(),443).is_none() { return app.discovery_error("Enter the JumpServer HTTPS origin first.", cx); }
                        let Some(state) = &mut panel.jumpserver else { return; };
                        state.tls_exception = (state.tls_exception.as_deref() != Some(typed.as_str())).then_some(typed);
                        cx.notify();
                    }))))
                .when(state.login_challenge.is_some(), |view| view
                    .child(notice_card(NoticeKind::Info, None, "JumpServer requires an authenticator code to finish signing in."))
                    .child(state.login_otp.field("Sign-in authenticator code")))
                .when(skip, |view| view.child(notice_card(NoticeKind::Warning, None, "An unverified server could intercept the API token. Install its CA if possible. Automatic password retrieval is disabled for this preview.")))
                .when(state.ask_release, |view| view.child(notice_card(NoticeKind::Info, None, "The API did not identify the installed release. Choose the version shown in JumpServer before reading inventory.")))
                .when(state.ask_release, |view| view.child(div().flex().flex_wrap().gap_2().children(Release::SUPPORTED.into_iter().enumerate().map(|(i, release)| {
                    AppButton::control(("jumpserver-version",i), ButtonVariant::Secondary, ButtonSize::Sm, state.release == Some(release)).child(release.label())
                        .on_click(cx.listener(move |app, _, _, cx| {
                            if let Some(state) = app.jump_state_mut() { state.release = Some(release); cx.notify(); }
                        }))
                }))))
                .child(div().flex().flex_shrink_0().flex_wrap().items_center().gap_2().child(
                    AppButton::new("jumpserver-read",
                        if state.login_challenge.is_some() { "Verify code" }
                        else if skip { "Read without TLS verification" }
                        else if state.use_token || state.source.is_some() { "Read JumpServer inventory" }
                        else { "Sign in" },
                        ButtonVariant::Primary)
                        .on_click(cx.listener(|app, _, _, cx| app.read_jumpserver(cx))),
                ).when(state.login_challenge.is_some() || state.source.is_some(), |row| row.child(
                    AppButton::new("jumpserver-login-reset", "Cancel sign-in", ButtonVariant::Secondary)
                        .on_click(cx.listener(|app, _, _, cx| {
                            if let Some(state) = app.jump_state_mut() {
                                state.source = None;
                                state.login_challenge = None;
                                state.login_otp.clear(cx);
                                state.release = None;
                                state.ask_release = false;
                                cx.notify();
                            }
                        })),
                )))
                .when(state.source.is_none() && state.login_challenge.is_none(), |view| {
                    view.child(
                        div().w_full().flex_shrink_0().border_t_1().border_color(rgb(MacTheme::BORDER)).pt_3()
                            .child(discovery_section_title("Results", "Results appear here after you read a source.")),
                    )
                });
        };
        let asset_conflicts = inventory.asset_repeats.conflicting;
        let account_conflicts = inventory.account_repeats.conflicting;
        if asset_conflicts != 0 || account_conflicts != 0 {
            view = view.child(div().flex_shrink_0().child(notice_card(
                NoticeKind::Warning,
                None,
                format!("Conflicting records omitted: {asset_conflicts} assets, {account_conflicts} accounts. The preview may be incomplete."),
            )));
        } else if inventory.asset_repeats.were_found() || inventory.account_repeats.were_found() {
            view = view.child(
                div()
                    .flex_shrink_0()
                    .text_xs()
                    .text_color(rgb(MacTheme::TEXT_SECONDARY))
                    .child("Repeated copies were combined. The preview may be incomplete."),
            );
        }
        let weak = cx.entity().downgrade();
        let id = panel.id;
        if !state.reviewing_assets {
            let query = state
                .credential_filter
                .read(cx)
                .value()
                .trim()
                .to_lowercase();
            let visible: Vec<_> = if state.group_exact {
                state
                    .credential_review
                    .iter()
                    .enumerate()
                    .filter(|(_, row)| query.is_empty() || row.search_text.contains(&query))
                    .map(|(index, row)| (row.representative, Some(index)))
                    .collect()
            } else {
                inventory
                    .credentials
                    .iter()
                    .enumerate()
                    .filter(|(_, row)| {
                        query.is_empty()
                            || row.username.to_lowercase().contains(&query)
                            || row.label.to_lowercase().contains(&query)
                    })
                    .map(|(index, _)| (index, None))
                    .collect()
            };
            let visible_count = visible.len();
            let list = gpui::uniform_list(
                "jumpserver-credentials",
                visible_count,
                move |range, _, cx| {
                    weak.update(cx, |app, cx| {
                        let Some(state) = app
                            .discovery_mut()
                            .filter(|p| p.id == id)
                            .and_then(|p| p.jumpserver.as_ref())
                        else {
                            return Vec::new();
                        };
                        let Some(inventory) = &state.inventory else {
                            return Vec::new();
                        };
                        range
                            .filter_map(|position| {
                                let (i, candidate) = visible.get(position)?;
                                let credential = inventory.credentials.get(*i)?;
                                let bucket = credential.key.clone();
                                let selected = state.shared.contains(&bucket);
                                let (title, usage, detail) = if let Some(candidate) =
                                    candidate.and_then(|index| state.credential_review.get(index))
                                {
                                    let detail = if candidate.records > 1 {
                                        "Same username · passwords not yet checked".into()
                                    } else if let Some(asset) =
                                        state.credential_asset_names.get(&bucket)
                                    {
                                        format!("{} · {asset}", credential.username)
                                    } else {
                                        credential.username.clone()
                                    };
                                    (candidate.title.clone(), candidate.asset_count, detail)
                                } else {
                                    let detail =
                                        state.credential_asset_names.get(&bucket).map_or_else(
                                            || credential.username.clone(),
                                            |asset| format!("{} · {asset}", credential.username),
                                        );
                                    (credential.label.clone(), credential.usage, detail)
                                };
                                let action = if state.group_exact || !credential.password {
                                    let status = if !credential.password {
                                        "Not a password account".into()
                                    } else if usage == 1 {
                                        "1 asset".into()
                                    } else {
                                        format!("{usage} assets")
                                    };
                                    div()
                                        .text_xs()
                                        .text_color(rgb(MacTheme::TEXT_SECONDARY))
                                        .child(status)
                                        .into_any_element()
                                } else {
                                    AppButton::control(
                                        ("jumpserver-share", *i),
                                        ButtonVariant::Secondary,
                                        ButtonSize::Sm,
                                        selected,
                                    )
                                    .w_full()
                                    .child(if selected {
                                        "Group identity ✓"
                                    } else {
                                        "Use group identity"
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
                                };
                                Some(
                                    jumpserver_review_row()
                                        .child(jumpserver_row_label(title, detail))
                                        .child(state.row_action(position).child(action)),
                                )
                            })
                            .collect()
                    })
                    .unwrap_or_default()
                },
            )
            .size_full();
            let comparison = state.exact_review.as_ref().filter(|_| state.group_exact);
            let authorize_compare = state.group_exact
                && state
                    .source
                    .as_ref()
                    .is_some_and(Source::can_request_passwords)
                && inventory
                    .credentials
                    .iter()
                    .any(|credential| credential.password);
            let review_rows = if let Some(comparison) = comparison {
                self.jumpserver_compared_list(comparison, panel, state, cx)
            } else if visible_count == 0 {
                div()
                    .p_3()
                    .text_sm()
                    .child("No credentials match this view.")
                    .into_any_element()
            } else {
                list.into_any_element()
            };
            return view
                .child(discovery_section_title(
                    "1. Review credentials",
                    "Choose how to store the credentials for the assets you import.",
                ))
                .child(
                    div()
                        .text_xs()
                        .text_color(rgb(MacTheme::TEXT_SECONDARY))
                        .child(format!(
                            "JumpServer {} · {} assets · {} account entries",
                            state.release.map(Release::label).unwrap_or(""),
                            inventory.assets.len(),
                            inventory
                                .assets
                                .iter()
                                .map(|asset| asset.accounts.len())
                                .sum::<usize>(),
                        )),
                )
                .child(state.grouping_switch(cx))
                .when(authorize_compare, |view| {
                    view.child(div().flex().flex_col().items_start().gap_1().flex_shrink_0()
                        .child(div().text_xs().text_color(rgb(MacTheme::TEXT_SECONDARY))
                            .child("Read the passwords JumpServer allows for all discovered accounts in this inventory. They’re discarded after comparison; nothing is imported."))
                        .when(state.compare_otp_required, |view| view
                            .child(state.compare_otp.field("Password review authenticator code")))
                        .child(AppButton::sized("jumpserver-compare-passwords",
                            if state.compare_otp_required { "Verify code and compare" }
                            else if comparison.is_some() { "Compare again" }
                            else { "Read and compare passwords" },
                            ButtonVariant::Secondary, ButtonSize::Sm)
                            .on_click(cx.listener(|app, _, _, cx| app.compare_jumpserver_credentials(cx)))))
                })
                .when_some(comparison, |view, result| {
                    view.child(div().flex_shrink_0().text_xs()
                        .text_color(rgb(MacTheme::TEXT_SECONDARY))
                        .child(format!("{} verified account passwords · {} matching groups across assets · {} passwords unavailable",
                            result.compared, result.groups.iter().filter(|group| group.assets.len() > 1).count(), result.unavailable)))
                })
                .child(jumpserver_field().child(TextField::new(
                    "Filter credentials",
                    state.credential_filter.clone(),
                )))
                .child(state.review_list().child(review_rows))
                .child(
                    div()
                        .flex()
                        .flex_shrink_0()
                        .flex_wrap()
                        .items_center()
                        .gap_2()
                        .child(self.jump_restart_button(cx))
                        .child(
                            AppButton::new(
                                "jumpserver-review-assets",
                                "Choose assets",
                                ButtonVariant::Primary,
                            )
                            .on_click(cx.listener(|app, _, _, cx| {
                                if let Some(state) = app.jump_state_mut() {
                                    state.reviewing_assets = true;
                                    cx.notify();
                                }
                            })),
                        ),
                );
        }

        let query = panel.filter_value.clone();
        let visible = inventory
            .assets
            .iter()
            .enumerate()
            .filter(|(_, asset)| jumpserver_asset_matches(asset, &query))
            .map(|(index, _)| index)
            .collect::<Vec<_>>();
        let visible_count = visible.len();
        let needs_review = state
            .selected
            .values()
            .filter(|pick| pick.profile.is_none())
            .count()
            + inventory
                .assets
                .iter()
                .filter(|asset| {
                    !asset.accounts.is_empty()
                        && state
                            .selected
                            .get(&asset.id)
                            .is_some_and(|pick| pick.profile.is_some() && pick.account.is_none())
                })
                .count();
        let list = gpui::uniform_list("jumpserver-assets", visible_count, move |range, _, cx| {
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
                                    "Ask at connect".into()
                                } else {
                                    "Account required".into()
                                }
                            },
                            |account| account.username.clone(),
                        );
                        let protocol = pick
                            .profile
                            .and_then(|i| asset.profiles.get(i))
                            .map_or_else(
                                || "Protocol required".into(),
                                |(protocol, port)| {
                                    format!("{} {port}", protocol.as_str().to_ascii_uppercase())
                                },
                            );
                        let configuration_needed = pick.profile.is_none()
                            || (!asset.accounts.is_empty() && account.is_none());
                        let label = asset.name.clone();

                        Some(
                            jumpserver_review_row()
                                .child(
                                    div().w(px(24.0)).flex_shrink_0().child(
                                        checkbox_control(
                                            ("jumpserver-asset-select", index),
                                            selected,
                                            "",
                                        )
                                        .tooltip(move |_, cx| {
                                            cx.new(|_| AppTooltip(format!("Select {label}").into()))
                                                .into()
                                        })
                                        .on_click(
                                            cx.listener(move |app, _, _, cx| {
                                                app.jump_toggle_asset(index, cx)
                                            }),
                                        ),
                                    ),
                                )
                                .child(div().flex_shrink_0().child(crate::ui::icon::render_icon(
                                    asset.icon.as_deref().unwrap_or("hosts"),
                                    false,
                                    24.0,
                                )))
                                .child(jumpserver_row_label(
                                    asset.name.clone(),
                                    format!("{} · {protocol} · {account_status}", asset.address),
                                ))
                                .child(
                                    state.row_action(position).child(
                                        AppButton::control(
                                            ("jumpserver-asset-edit", index),
                                            ButtonVariant::Secondary,
                                            ButtonSize::Sm,
                                            state.editing == Some(index),
                                        )
                                        .w_full()
                                        .child(if configuration_needed {
                                            "Choose connection"
                                        } else {
                                            "Configure"
                                        })
                                        .on_click(
                                            cx.listener(move |app, _, _, cx| {
                                                if let Some(state) = app.jump_state_mut() {
                                                    state.editing = (state.editing != Some(index))
                                                        .then_some(index);
                                                    state.manual.update(cx, |field, cx| {
                                                        field.clear_secret(cx)
                                                    });
                                                    cx.notify();
                                                }
                                            }),
                                        ),
                                    ),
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
                "2. Choose assets",
                "Select the hosts to import. Configure a row if it needs a protocol or account.",
            ))
            .child(jumpserver_field().child(TextField::new("Filter assets", panel.filter.clone())))
            .child(
                div()
                    .flex()
                    .flex_shrink_0()
                    .flex_wrap()
                    .gap_2()
                    .items_center()
                    .child(
                        div()
                            .text_sm()
                            .font_weight(FontWeight::SEMIBOLD)
                            .child(format!("{} selected", state.selected.len())),
                    )
                    .when(needs_review > 0, |row| {
                        row.child(
                            div()
                                .text_xs()
                                .text_color(rgb(MacTheme::TEXT_SECONDARY))
                                .child(format!("{needs_review} need configuration")),
                        )
                    })
                    .child(
                        AppButton::sized(
                            "jumpserver-select-ready",
                            "Select ready results",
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
                                if !jumpserver_asset_matches(asset, &panel.filter_value) {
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
            .child(state.review_list().child(if visible_count == 0 {
                div()
                    .p_3()
                    .text_sm()
                    .child("No assets match this view.")
                    .into_any_element()
            } else {
                list.into_any_element()
            }));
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
                    .flex_shrink_0()
                    .overflow_y_scroll()
                    .border_1()
                    .rounded_md()
                    .border_color(rgb(MacTheme::SEPARATOR))
                    .bg(rgb(MacTheme::SURFACE))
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
        let verified = state
            .source
            .as_ref()
            .is_some_and(Source::can_request_passwords);
        let counts = state.import_password_counts(inventory, verified);
        let with_passwords = counts.saved + counts.requested;
        let import_label = if state.otp_required && counts.requested > 0 {
            "Verify code and import"
        } else if with_passwords > 0 {
            "Import hosts with passwords"
        } else if counts.ask > 0 {
            "Import hosts without passwords"
        } else {
            "Import selected hosts"
        };
        let import_button = if state.selected.is_empty() || needs_review > 0 || counts.blocked > 0 {
            AppButton::disabled(import_label, ButtonSize::Sm).into_any_element()
        } else {
            AppButton::sized(
                "jumpserver-import",
                import_label,
                ButtonVariant::Primary,
                ButtonSize::Sm,
            )
            .on_click(cx.listener(|app, _, _, cx| app.import_jumpserver_preview(cx)))
            .into_any_element()
        };
        let actions = div()
            .flex()
            .flex_wrap()
            .flex_shrink_0()
            .items_center()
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
                        app.discovery_error("Apply or clear the password you typed first.", cx);
                    }
                })),
            )
            .child(import_button);
        view.child(
            div()
                .flex()
                .flex_col()
                .flex_shrink_0()
                .gap_2()
                .border_t_1()
                .border_color(rgb(MacTheme::SEPARATOR))
                .pt_3()
                .child(jumpserver_field().child(
                    TextField::new("Destination group", panel.group.clone()).required(true),
                ))
                .when(with_passwords > 0 || counts.ask > 0, |footer| {
                    footer.child(div().text_sm().child(format!(
                        "{with_passwords} with passwords · {} will ask when connecting",
                        counts.ask
                    )))
                })
                .when(with_passwords > 0, |footer| {
                    footer.child(
                        div()
                            .text_xs()
                            .text_color(rgb(MacTheme::TEXT_SECONDARY))
                            .child("Passwords are saved in this vault. Direct connections do not use JumpServer rotation or session auditing."),
                    )
                })
                .when(counts.blocked > 0, |footer| {
                    footer.child(notice_card(
                        NoticeKind::Warning,
                        None,
                        format!("{} selected hosts need verified HTTPS for password import. Reconnect with a trusted certificate or configure those accounts to enter a password or Ask when connecting.", counts.blocked),
                    ))
                })
                .when(state.otp_required && counts.requested > 0, |footer| {
                    footer.child(state.otp.field("Account password confirmation code"))
                })
                .child(actions),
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
                row.child(jumpserver_field().child(PasswordField::new(
                    "Optional password",
                    state.manual.clone(),
                )))
                .child(
                    div().flex().items_start().child(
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
                    ),
                )
            })
            .child(
                inline_toggle_switch(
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

#[cfg(feature = "monitoring-acceptance")]
pub(super) fn verify_jumpserver_geometry(cx: &mut App) {
    use gpui::{size, WindowBounds, WindowOptions};
    use shellumi_core::infrastructure::jumpserver::{Asset, Credential};

    let handle = cx
        .open_window(
            WindowOptions {
                window_bounds: Some(WindowBounds::Windowed(gpui::Bounds::centered(
                    None,
                    size(px(1280.0), px(770.0)),
                    cx,
                ))),
                ..Default::default()
            },
            |window, cx| cx.new(|cx| Shellumi::new(None, window, cx)),
        )
        .unwrap();
    handle
        .update(cx, |app, window, cx| {
            app.hosts = HostState::Loaded(Vec::new());
            app.open_infrastructure_tab(InfraModalTab::Managed, window, cx);
            app.select_discovery_provider(Provider::JumpServer, cx);
        })
        .unwrap();
    cx.update_window(handle.into(), |_, window, cx| window.draw(cx).clear())
        .unwrap();
    handle
        .update(cx, |app, _, cx| {
            let state = app.jump_state_mut().unwrap();
            let bounds = state.layout.token_switch.bounds();
            assert!(
                bounds.size.width >= px(150.0) && bounds.size.width < px(320.0),
                "token switch should fit its label without spanning the form: {bounds:?}"
            );
            assert!(
                bounds.size.height >= px(22.0) && bounds.size.height <= px(36.0),
                "token switch must stay on one line: {bounds:?}"
            );
            state.release = Some(Release::V4);
            state.group_exact = false;
            state.inventory = Some(Inventory {
                assets: (0..20)
                    .map(|i| Asset {
                        id: Uuid::from_u128(i + 1),
                        name: if i == 1 {
                            "A very long synthetic asset name ".repeat(5)
                        } else {
                            format!("Asset {i}")
                        },
                        address: "asset.example".into(),
                        profiles: vec![(ConnectionProtocol::Ssh, 22)],
                        accounts: Vec::new(),
                        icon: None,
                    })
                    .collect(),
                credentials: (0..20)
                    .map(|i| Credential {
                        key: format!("credential-{i}"),
                        label: if i == 1 {
                            "A long synthetic credential name ".repeat(5)
                        } else {
                            format!("Account {i}")
                        },
                        username: "operator".into(),
                        password: true,
                        usage: 1,
                    })
                    .collect(),
                asset_repeats: Default::default(),
                account_repeats: Default::default(),
            });
            cx.notify();
        })
        .unwrap();
    for assets in [false, true] {
        handle
            .update(cx, |app, _, cx| {
                let state = app.jump_state_mut().unwrap();
                state.reviewing_assets = assets;
                state.layout.action = Default::default();
                cx.notify();
            })
            .unwrap();
        cx.update_window(handle.into(), |_, window, cx| window.draw(cx).clear())
            .unwrap();
        handle
            .update(cx, |app, window, _| {
                let probe = &app.jump_state_mut().unwrap().layout;
                let list = probe.review_list.bounds();
                let [first, second] = probe.action.each_ref().map(gpui::ScrollHandle::bounds);
                assert!(
                    list.size.width <= px(JUMPSERVER_WIDTH) && list.size.width > px(350.0),
                    "{list:?}"
                );
                assert!(
                    list.size.height >= px(112.0) && list.bottom() <= window.viewport_size().height,
                    "{list:?}"
                );
                assert!(
                    first.size.width == px(JUMPSERVER_ACTION_WIDTH)
                        && second.size.width == first.size.width
                );
                assert_eq!(
                    first.origin.x, second.origin.x,
                    "row actions must align at different label lengths"
                );
                assert!(first.right() <= list.right() && second.top() > first.top());
            })
            .unwrap();
    }
    handle
        .update(cx, |_, window, _| window.remove_window())
        .unwrap();
    println!("JUMPSERVER_REVIEW_LAYOUT_COMPACT_AND_ALIGNED");
}

#[cfg(test)]
mod tests {
    use super::*;
    use shellumi_core::infrastructure::jumpserver::{Asset, Credential};

    #[test]
    fn jumpserver_import_passwords_are_requested_by_default_on_verified_https() {
        use ImportPassword::{Ask, NeedsVerifiedTls, Request, Saved};

        assert_eq!(import_password(true, false, false, true), Request);
        assert_eq!(import_password(true, false, false, false), NeedsVerifiedTls);
        assert_eq!(import_password(true, true, false, false), Saved);
        assert_eq!(import_password(true, false, true, true), Ask);
        assert_eq!(import_password(false, false, false, true), Ask);
    }

    #[test]
    fn username_review_counts_distinct_assets_without_claiming_equal_passwords() {
        let asset = |id, ids: &[u128]| Asset {
            id: Uuid::from_u128(id),
            name: format!("Asset {id}"),
            address: format!("asset-{id}.example"),
            profiles: vec![(ConnectionProtocol::Ssh, 22)],
            icon: None,
            accounts: ids
                .iter()
                .map(|&account| Account {
                    id: Uuid::from_u128(account),
                    asset: Uuid::from_u128(id),
                    name: format!("Account {account}"),
                    username: "operator".into(),
                    password: true,
                    credential_key: account.to_string(),
                })
                .collect(),
        };
        let inventory = Inventory {
            assets: vec![asset(1, &[10, 11]), asset(2, &[12])],
            credentials: (10..13)
                .map(|id| Credential {
                    key: id.to_string(),
                    label: format!("Account {id}"),
                    username: "operator".into(),
                    password: true,
                    usage: 1,
                })
                .collect(),
            asset_repeats: Default::default(),
            account_repeats: Default::default(),
        };
        let review = credential_review(&inventory);
        assert_eq!(review.len(), 1);
        assert_eq!(review[0].records, 3);
        assert_eq!(review[0].asset_count, 2);
        assert!(review[0].search_text.contains("account 12"));
    }
}
