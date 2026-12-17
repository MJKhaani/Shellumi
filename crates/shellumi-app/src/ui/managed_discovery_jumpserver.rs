//! JumpServer setup → account review → asset selection → atomic vault import.
use super::*;
use crate::ui::components::otp::Otp;
use gpui::SharedString;
use shellumi_core::infrastructure::jumpserver::{
    sign_in, Account, CopyError, ImportHost, Inventory, LoginChallenge, PasswordComparison,
    Release, SignIn, Source,
};
use shellumi_ui::components::form::{checkbox_control, inline_toggle_switch};
use std::collections::{BTreeMap, HashMap, HashSet};
use uuid::Uuid;

#[cfg(feature = "monitoring-acceptance")]
const JUMPSERVER_WIDTH: f32 = 1400.0;
const JUMPSERVER_FIELD_WIDTH: f32 = 480.0;
const JUMPSERVER_ACTION_WIDTH: f32 = 154.0;

fn jumpserver_field() -> Div {
    div()
        .w_full()
        .max_w(px(JUMPSERVER_FIELD_WIDTH))
        .flex_shrink_0()
}

fn jumpserver_review_viewport() -> Div {
    // The asset scrollbar fills a flex parent. A block wrapper can give its
    // virtual list zero height even when the surrounding card has room.
    div().flex().flex_col().flex_1().min_h_0().min_w_0()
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

fn jump_cell(text: impl Into<SharedString>, width: f32) -> Div {
    div()
        .w(px(width))
        .min_w_0()
        .truncate()
        .text_xs()
        .text_color(rgb(MacTheme::TEXT_SECONDARY))
        .child(text.into())
}

fn jump_table_header(assets: bool) -> Div {
    div()
        .w_full()
        .min_w_0()
        .h(px(32.0))
        .flex()
        .items_center()
        .flex_shrink_0()
        .gap_3()
        .px_3()
        .border_b_1()
        .border_color(rgb(MacTheme::SEPARATOR))
        .when(assets, |row| row.child(div().w(px(24.0)).flex_shrink_0()))
        .child(
            div()
                .flex_1()
                .min_w_0()
                .text_xs()
                .font_weight(FontWeight::SEMIBOLD)
                .child(if assets { "ASSET" } else { "CREDENTIAL" }),
        )
        .child(jump_cell(
            if assets { "PROTOCOL" } else { "USED BY" },
            104.0,
        ))
        .child(jump_cell(
            if assets { "CREDENTIAL" } else { "ACCESS" },
            106.0,
        ))
        .when(assets, |row| row.child(jump_cell("IMPORT AS", 118.0)))
        .child(jump_cell(
            if assets { "OPTIONS" } else { "IMPORT AS" },
            JUMPSERVER_ACTION_WIDTH,
        ))
}

fn jump_read_only(label: &'static str, value: impl Into<SharedString>) -> Div {
    div()
        .flex()
        .flex_col()
        .gap_1()
        .min_w_0()
        .flex_1()
        .child(
            div()
                .text_xs()
                .text_color(rgb(MacTheme::TEXT_SECONDARY))
                .child(label),
        )
        .child(
            div()
                .h(px(34.0))
                .px_3()
                .flex()
                .items_center()
                .min_w_0()
                .truncate()
                .rounded_md()
                .bg(rgb(MacTheme::INPUT_BG))
                .border_1()
                .border_color(rgb(MacTheme::SEPARATOR))
                .text_sm()
                .text_color(rgb(MacTheme::TEXT_SECONDARY))
                .child(value.into()),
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
        || asset.accounts.iter().any(|account| {
            account.username.to_lowercase().contains(query)
                || account.name.to_lowercase().contains(query)
        })
        || asset
            .icon
            .as_deref()
            .and_then(shellumi_core::host_logo::label)
            .is_some_and(|label| label.to_lowercase().contains(query))
}

fn asset_in_view(
    asset: &shellumi_core::infrastructure::jumpserver::Asset,
    state: &State,
    query: &str,
) -> bool {
    asset_matches_filters(
        asset,
        query,
        state.protocol_filter,
        state.choices.get(&asset.id).and_then(|pick| pick.profile),
        !state.selected_only || state.selected.contains_key(&asset.id),
    )
}

fn asset_matches_filters(
    asset: &shellumi_core::infrastructure::jumpserver::Asset,
    query: &str,
    protocol: Option<ConnectionProtocol>,
    profile: Option<usize>,
    in_selection_scope: bool,
) -> bool {
    in_selection_scope
        && jumpserver_asset_matches(asset, query)
        && protocol.is_none_or(|protocol| {
            let chosen = profile.and_then(|index| asset.profiles.get(index));
            chosen.map_or_else(
                || {
                    asset
                        .profiles
                        .iter()
                        .any(|(candidate, _)| *candidate == protocol)
                },
                |(candidate, _)| *candidate == protocol,
            )
        })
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

    compare_otp: Otp,
    compare_otp_required: bool,
    comparing_passwords: bool,
    exact_review: Option<PasswordComparison>,
    verified_accounts: HashSet<Uuid>,
    asset_index: HashMap<Uuid, usize>,
    manual: Entity<TextInput>,
    release: Option<Release>,
    release_open: bool,
    release_focus: FocusHandle,
    tls_exception: Option<String>,
    private_token: bool,
    inventory: Option<Inventory>,
    credential_asset_names: HashMap<String, String>,
    credential_filter: Entity<TextInput>,
    identity_mode_menu: Option<usize>,
    credential_review: Vec<CredentialReview>,
    shared_exact: HashMap<Uuid, String>,
    protocol_filter: Option<ConnectionProtocol>,
    selected_only: bool,
    asset_filter_menu: Option<&'static str>,
    asset_account_menu: Option<usize>,
    asset_scroll: gpui::UniformListScrollHandle,
    asset_scroll_grab: std::rc::Rc<std::cell::Cell<Option<f32>>>,
    source: Option<Source>,
    reviewing_assets: bool,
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
    login_otp: gpui::ScrollHandle,
    login_details: gpui::ScrollHandle,
    login_card: gpui::ScrollHandle,
    login_headings: [gpui::ScrollHandle; 2],
    review_list: gpui::ScrollHandle,
    action: [gpui::ScrollHandle; 2],
}

impl State {
    pub(super) fn step(&self) -> usize {
        if self.reviewing_assets {
            2
        } else {
            usize::from(self.inventory.is_some())
        }
    }

    #[cfg(feature = "monitoring-acceptance")]
    pub(super) fn login_code_bounds(&self) -> gpui::Bounds<gpui::Pixels> {
        self.layout.login_otp.bounds()
    }

    #[cfg(feature = "monitoring-acceptance")]
    pub(super) fn login_card_bounds(&self) -> [gpui::Bounds<gpui::Pixels>; 2] {
        [
            self.layout.login_details.bounds(),
            self.layout.login_card.bounds(),
        ]
    }

    #[cfg(feature = "monitoring-acceptance")]
    pub(super) fn login_heading_bounds(&self) -> [gpui::Bounds<gpui::Pixels>; 2] {
        self.layout
            .login_headings
            .each_ref()
            .map(gpui::ScrollHandle::bounds)
    }

    fn import_password(&self, account: Option<&Account>, verified: bool) -> ImportPassword {
        import_password(
            account.is_some_and(|account| account.password),
            account.is_some_and(|account| self.passwords.contains_key(&account.id)),
            account.is_some_and(|account| {
                self.ask.contains(&account.id)
                    || (self.exact_review.is_some()
                        && !self.verified_accounts.contains(&account.id)
                        && !self.passwords.contains_key(&account.id))
            }),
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

    fn auth_mode_switch(&self, animate: bool) -> gpui::Stateful<Div> {
        let control = inline_toggle_switch(
            "jumpserver-use-token",
            self.use_token,
            animate,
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

    pub(super) fn reset_asset_scroll(&mut self) {
        self.asset_account_menu = None;
        self.asset_scroll
            .0
            .borrow()
            .base_handle
            .set_offset(gpui::Point::default());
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
                self.release_open = false;
            }
        }
    }

    pub(super) fn new(cx: &mut Context<Shellumi>) -> Self {
        let credential_filter = input(cx, "Search account name or username");
        cx.observe(&credential_filter, |app, _, cx| {
            if let Some(state) = app.jump_state_mut() {
                state.identity_mode_menu = None;
            }
            cx.notify();
        })
        .detach();
        Self {
            organization: input(cx, "Default organization"),
            username: input(cx, "JumpServer username"),
            login_otp: Otp::new(cx),
            login_challenge: None,
            use_token: false,
            reviewed_endpoint: String::new(),

            compare_otp: Otp::new(cx),
            compare_otp_required: false,
            comparing_passwords: false,
            exact_review: None,
            verified_accounts: HashSet::new(),
            asset_index: HashMap::new(),
            manual: cx.new(|cx| TextInput::new(cx, "", "Enter a password if authorized").masked()),
            release: None,
            release_open: false,
            release_focus: cx.focus_handle().tab_stop(true),
            tls_exception: None,
            private_token: false,
            inventory: None,
            credential_asset_names: HashMap::new(),
            credential_filter,
            identity_mode_menu: None,
            credential_review: Vec::new(),
            shared_exact: HashMap::new(),
            protocol_filter: None,
            selected_only: false,
            asset_filter_menu: None,
            asset_account_menu: None,
            asset_scroll: gpui::UniformListScrollHandle::new(),
            asset_scroll_grab: Default::default(),
            source: None,
            reviewing_assets: false,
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
        if state.inventory.is_some() {
            return;
        }
        let Some(chosen_release) = state.release else {
            return self.discovery_error(
                "Choose the installed JumpServer version before signing in.",
                cx,
            );
        };
        state.release_open = false;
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
                let inventory = source.discover(chosen_release).await?;
                Ok::<_, String>(ReadOutcome::Preview(chosen_release, inventory, source))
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
                    Ok(ReadOutcome::Preview(release, inventory, source)) => {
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
        state.identity_mode_menu = None;
        state.verified_accounts.clear();
        state.shared_exact.clear();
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
                        state.verified_accounts = comparison
                            .groups
                            .iter()
                            .flat_map(|group| group.accounts.iter().copied())
                            .collect();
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
        let (Some(source), Some(inventory)) = (state.source.clone(), state.inventory.as_ref())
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
                let ask = state.import_password(account, verified) == ImportPassword::Ask;
                let shared_credential = account
                    .filter(|_| !ask)
                    .and_then(|account| state.shared_exact.get(&account.id).cloned());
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
                let rows = source.prepare_passwords(rows).await?;
                let matched = rows
                    .iter()
                    .filter_map(|row| row.shared_credential.as_ref())
                    .collect::<HashSet<_>>()
                    .len();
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
                                if let Some(state) = &mut panel.jumpserver {
                                    state.compare_otp_required = true;
                                    state.reviewing_assets = false;
                                }
                                "Verify password access in Credentials, then return to Assets. Your selection is kept and nothing was saved.".to_owned()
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
        let Some(inventory) = state.inventory.as_ref() else {
            return div().into_any_element();
        };
        let matches_query = |text: &str| query.is_empty() || text.to_lowercase().contains(&query);
        let mut visible = comparison
            .groups
            .iter()
            .enumerate()
            .filter(|(_, group)| {
                matches_query(&group.username)
                    || group.assets.iter().any(|id| {
                        state
                            .asset_index
                            .get(id)
                            .and_then(|index| inventory.assets.get(*index))
                            .is_some_and(|asset| matches_query(&asset.name))
                    })
            })
            .map(|(index, _)| (index, None))
            .collect::<Vec<_>>();
        let mut unavailable = BTreeMap::<String, HashSet<Uuid>>::new();
        for asset in &inventory.assets {
            for account in &asset.accounts {
                if !state.verified_accounts.contains(&account.id)
                    && (matches_query(&account.username) || matches_query(&asset.name))
                {
                    unavailable
                        .entry(account.username.clone())
                        .or_default()
                        .insert(asset.id);
                }
            }
        }
        visible.extend(
            unavailable
                .into_iter()
                .map(|(name, assets)| (0, Some((name, assets.len())))),
        );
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
                weak.update(cx, |app, cx| {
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
                            let (index, unavailable) = visible.get(position)?;
                            if let Some((name, assets)) = unavailable {
                                return Some(
                                    jumpserver_review_row()
                                        .child(crate::ui::icon::render_icon(
                                            "public_key",
                                            false,
                                            24.0,
                                        ))
                                        .child(jumpserver_row_label(
                                            name.clone(),
                                            "Password not available for comparison".into(),
                                        ))
                                        .child(jump_cell(format!("{assets} assets"), 104.0))
                                        .child(jump_cell("Unavailable", 106.0))
                                        .child(state.row_action(position).child(jump_cell(
                                            "Ask on connect",
                                            JUMPSERVER_ACTION_WIDTH,
                                        ))),
                                );
                            }
                            let group = comparison.groups.get(*index)?;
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
                            let accounts = group.accounts.clone();
                            let reusable = accounts
                                .iter()
                                .all(|id| state.shared_exact.contains_key(id));
                            let bucket = accounts.first().map(|id| format!("reviewed:{id}"))?;
                            let expanded = state.identity_mode_menu == Some(position);
                            let trigger = combo_box_trigger(
                                ("jumpserver-share-verified", position),
                                if reusable {
                                    "Reusable identity"
                                } else {
                                    "Save on host"
                                },
                                expanded,
                            )
                            .on_click(cx.listener(
                                move |app, _, _, cx| {
                                    if let Some(state) = app.jump_state_mut() {
                                        state.identity_mode_menu = (state.identity_mode_menu
                                            != Some(position))
                                        .then_some(position);
                                        cx.notify();
                                    }
                                },
                            ));
                            let choices = expanded.then(|| {
                                div()
                                    .id(("jumpserver-identity-mode-choices", position))
                                    .children(
                                        [(true, "Reusable identity"), (false, "Save on host")]
                                            .into_iter()
                                            .map(|(reuse, label)| {
                                                let accounts = accounts.clone();
                                                let bucket = bucket.clone();
                                                combo_box_option(
                                                    (
                                                        "jumpserver-identity-mode",
                                                        usize::from(reuse),
                                                    ),
                                                    label,
                                                    reuse == reusable,
                                                )
                                                .on_click(cx.listener(move |app, _, _, cx| {
                                                    if let Some(state) = app.jump_state_mut() {
                                                        for account in &accounts {
                                                            if reuse {
                                                                state.shared_exact.insert(
                                                                    *account,
                                                                    bucket.clone(),
                                                                );
                                                            } else {
                                                                state.shared_exact.remove(account);
                                                            }
                                                        }
                                                        state.identity_mode_menu = None;
                                                        cx.notify();
                                                    }
                                                }))
                                            }),
                                    )
                            });
                            Some(
                                jumpserver_review_row()
                                    .child(crate::ui::icon::render_icon("public_key", false, 24.0))
                                    .child(jumpserver_row_label(
                                        group.username.clone(),
                                        description,
                                    ))
                                    .child(jump_cell(count, 104.0))
                                    .child(jump_cell("Verified", 106.0))
                                    .child(state.row_action(position).child(combo_box(
                                        trigger,
                                        choices,
                                        JUMPSERVER_ACTION_WIDTH,
                                    ))),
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

    fn jumpserver_sign_in(
        &self,
        panel: &DiscoveryPanel,
        state: &State,
        cx: &mut Context<Self>,
    ) -> gpui::Stateful<Div> {
        let awaiting_otp = state.login_challenge.is_some();
        let sign_in_locked = awaiting_otp || panel.busy;
        let endpoint = panel.endpoint.read(cx).value();
        let not_verified = state.tls_exception.as_deref() == Some(endpoint);
        let release_label = state
            .release
            .map(Release::label)
            .unwrap_or("Choose version");
        let sign_in_heading = discovery_card_heading(
            crate::ui::icon::render_icon("provider_jumpserver", false, 32.0),
            "Sign-in details",
        );
        #[cfg(feature = "monitoring-acceptance")]
        let sign_in_heading = sign_in_heading.track_scroll(&state.layout.login_headings[0]);
        let details = discovery_connect_card()
            .min_h(px(266.0))
            .child(sign_in_heading)
            .when(awaiting_otp, |form| {
                form.child(
                    div()
                        .text_sm()
                        .text_color(crate::theme::success())
                        .child("✓ Password accepted"),
                )
            })
            .when(sign_in_locked, |form| {
                form.child(jump_read_only("Server address", endpoint.to_owned()))
                    .child(
                        div()
                            .flex()
                            .flex_wrap()
                            .gap_2()
                            .when(!state.use_token, |row| {
                                row.child(jump_read_only(
                                    "Username",
                                    state.username.read(cx).value().to_owned(),
                                ))
                            })
                            .child(jump_read_only(
                                if state.use_token {
                                    "API token"
                                } else {
                                    "Password"
                                },
                                "••••••••",
                            )),
                    )
                    .child(jump_read_only("JumpServer version", release_label))
                    .child(
                        div()
                            .text_xs()
                            .text_color(rgb(MacTheme::TEXT_SECONDARY))
                            .child(if awaiting_otp {
                                "Sign-in details are locked while you verify."
                            } else {
                                "Sign-in details are locked while the request runs."
                            }),
                    )
            })
            .when(!sign_in_locked, |form| {
                form.child(
                    TextField::new("JumpServer HTTPS origin", panel.endpoint.clone())
                        .required(true),
                )
                .child(
                    div()
                        .flex()
                        .flex_wrap()
                        .gap_2()
                        .when(!state.use_token, |row| {
                            row.child(div().flex_1().min_w(px(160.0)).child(
                                TextField::new("Username", state.username.clone()).required(true),
                            ))
                        })
                        .child(
                            div().flex_1().min_w(px(160.0)).child(
                                PasswordField::new(
                                    if state.use_token {
                                        "JumpServer REST API token"
                                    } else {
                                        "Password"
                                    },
                                    panel.secret.clone(),
                                )
                                .required(true),
                            ),
                        ),
                )
                .child(
                    div()
                        .flex()
                        .flex_wrap()
                        .gap_2()
                        .items_end()
                        .child(div().flex_1().min_w(px(160.0)).child(TextField::new(
                            "Organization UUID (optional)",
                            state.organization.clone(),
                        )))
                        .child(
                            div()
                                .w(px(200.0))
                                .max_w_full()
                                .flex()
                                .flex_col()
                                .gap_1()
                                .child(div().text_sm().child("JumpServer version"))
                                .child(combo_box(
                                    combo_box_trigger(
                                        "jumpserver-version",
                                        release_label,
                                        state.release_open,
                                    )
                                    .track_focus(&state.release_focus)
                                    .on_key_down(cx.listener(
                                        |app, event: &gpui::KeyDownEvent, _, cx| {
                                            if event.keystroke.modifiers.modified() {
                                                return;
                                            }
                                            let Some(state) = app
                                                .jump_state_mut()
                                                .filter(|state| state.login_challenge.is_none())
                                            else {
                                                return;
                                            };
                                            let choices = Release::SUPPORTED;
                                            match event.keystroke.key.as_str() {
                                                "down" | "up" => {
                                                    let next = state
                                                        .release
                                                        .and_then(|release| {
                                                            choices.iter().position(|choice| {
                                                                *choice == release
                                                            })
                                                        })
                                                        .map_or(0, |index| {
                                                            if event.keystroke.key == "down" {
                                                                (index + 1) % choices.len()
                                                            } else {
                                                                (index + choices.len() - 1)
                                                                    % choices.len()
                                                            }
                                                        });
                                                    state.release = Some(choices[next]);
                                                }
                                                "escape" if state.release_open => {
                                                    state.release_open = false
                                                }
                                                "enter" | "space" => {
                                                    state.release_open = !state.release_open
                                                }
                                                _ => return,
                                            }
                                            cx.stop_propagation();
                                            cx.notify();
                                        },
                                    ))
                                    .on_click(cx.listener(
                                        |app, _, _, cx| {
                                            if let Some(state) = app
                                                .jump_state_mut()
                                                .filter(|state| state.login_challenge.is_none())
                                            {
                                                state.release_open = !state.release_open;
                                                cx.notify();
                                            }
                                        },
                                    )),
                                    state.release_open.then(|| {
                                        div().id("jumpserver-versions").flex().flex_col().children(
                                            Release::SUPPORTED.into_iter().enumerate().map(
                                                |(i, release)| {
                                                    combo_box_option(
                                                        ("jumpserver-version-option", i),
                                                        release.label(),
                                                        state.release == Some(release),
                                                    )
                                                    .on_click(cx.listener(move |app, _, _, cx| {
                                                        if let Some(state) =
                                                            app.jump_state_mut().filter(|state| {
                                                                state.login_challenge.is_none()
                                                            })
                                                        {
                                                            state.release = Some(release);
                                                            state.release_open = false;
                                                            cx.notify();
                                                        }
                                                    }))
                                                },
                                            ),
                                        )
                                    }),
                                    200.0,
                                )),
                        )
                        .child(
                            div()
                                .flex()
                                .flex_col()
                                .items_start()
                                .gap_2()
                                .child(
                                    state
                                        .auth_mode_switch(
                                            self.desktop.preferences.animations_enabled,
                                        )
                                        .on_click(cx.listener(|app, _, _, cx| {
                                            let Some(panel) =
                                                app.discovery_mut().filter(|panel| !panel.busy)
                                            else {
                                                return;
                                            };
                                            let Some(state) = panel
                                                .jumpserver
                                                .as_mut()
                                                .filter(|state| state.login_challenge.is_none())
                                            else {
                                                return;
                                            };
                                            state.use_token = !state.use_token;
                                            state.tls_exception = None;
                                            panel
                                                .secret
                                                .update(cx, |input, cx| input.clear_secret(cx));
                                            cx.notify();
                                        })),
                                )
                                .when(state.use_token, |row| {
                                    row.child(
                                        inline_toggle_switch(
                                            "jumpserver-private-token",
                                            state.private_token,
                                            self.desktop.preferences.animations_enabled,
                                            "Use private token instead of Bearer",
                                        )
                                        .on_click(
                                            cx.listener(|app, _, _, cx| {
                                                if let Some(state) = app.jump_state_mut() {
                                                    state.private_token = !state.private_token;
                                                    cx.notify();
                                                }
                                            }),
                                        ),
                                    )
                                    .child(
                                        inline_toggle_switch(
                                            "jumpserver-skip-tls",
                                            not_verified,
                                            false,
                                            "Skip TLS verification once",
                                        )
                                        .on_click(
                                            cx.listener(|app, _, _, cx| {
                                                let Some(panel) = app.discovery_mut() else {
                                                    return;
                                                };
                                                let value =
                                                    panel.endpoint.read(cx).value().to_owned();
                                                if https_origin_key(value.trim(), 443).is_none() {
                                                    return app.discovery_error(
                                                        "Enter the JumpServer HTTPS origin first.",
                                                        cx,
                                                    );
                                                }
                                                let Some(state) = &mut panel.jumpserver else {
                                                    return;
                                                };
                                                state.tls_exception =
                                                    (state.tls_exception.as_deref()
                                                        != Some(value.as_str()))
                                                    .then_some(value);
                                                cx.notify();
                                            }),
                                        ),
                                    )
                                }),
                        ),
                )
            });
        let details = details.id("jumpserver-connect-details");
        #[cfg(feature = "monitoring-acceptance")]
        let details = details.track_scroll(&state.layout.login_details);
        let form = div()
            .id("jumpserver-sign-in")
            .flex()
            .flex_1()
            .min_h_0()
            .w_full()
            .min_w_0()
            .overflow_y_scroll()
            .flex_col()
            .gap_3()
            .child(discovery_heading(
                "Connect to JumpServer",
                "Sign in to read assets and accounts your JumpServer user is allowed to access.",
            ))
            .child(discovery_connect_columns(
                details,
                self.jumpserver_login_otp_card(state, awaiting_otp, panel.busy),
                true,
            ))
            .when(not_verified, |form| form.child(notice_card(NoticeKind::Warning, None,
                "An unverified server could intercept the API token. Automatic password retrieval is disabled for this preview.")));
        div()
            .id("jumpserver-connect-stage")
            .w_full()
            .min_w_0()
            .min_h_0()
            .flex()
            .flex_1()
            .flex_col()
            .gap_3()
            .child(form)
            .child(
                div()
                    .flex()
                    .flex_shrink_0()
                    .items_center()
                    .flex_wrap()
                    .justify_end()
                    .gap_2()
                    .border_t_1()
                    .border_color(rgb(MacTheme::SEPARATOR))
                    .pt_2()
                    .when(panel.busy, |row| {
                        row.child(AppButton::disabled(
                            "Working with JumpServer…",
                            ButtonSize::Md,
                        ))
                    })
                    .when(!panel.busy, |row| {
                        row.when(awaiting_otp, |row| {
                            row.child(
                                AppButton::new(
                                    "jumpserver-login-reset",
                                    "Cancel & edit",
                                    ButtonVariant::Secondary,
                                )
                                .on_click(cx.listener(
                                    |app, _, _, cx| {
                                        if let Some(state) = app.jump_state_mut() {
                                            state.source = None;
                                            state.login_challenge = None;
                                            state.login_otp.clear(cx);
                                            cx.notify();
                                        }
                                    },
                                )),
                            )
                        })
                        .child(
                            AppButton::new(
                                "jumpserver-read",
                                if awaiting_otp {
                                    "Verify & continue"
                                } else if not_verified {
                                    "Read without TLS verification"
                                } else if state.use_token {
                                    "Read JumpServer inventory"
                                } else {
                                    "Sign in"
                                },
                                ButtonVariant::Primary,
                            )
                            .on_click(cx.listener(|app, _, _, cx| app.read_jumpserver(cx))),
                        )
                    }),
            )
    }

    fn jumpserver_login_otp_card(
        &self,
        state: &State,
        awaiting_otp: bool,
        busy: bool,
    ) -> gpui::Stateful<Div> {
        use shellumi_ui::components::otp::disabled_otp_field;
        let enabled = awaiting_otp && !busy && !state.use_token;
        let description = if enabled {
            "JumpServer requires an authenticator code."
        } else if busy {
            "Waiting for JumpServer to respond."
        } else if state.use_token {
            "API token sign-in does not use this code."
        } else {
            "This field unlocks if JumpServer requests a code after sign-in."
        };
        let heading = discovery_card_heading(
            crate::ui::icon::render_icon("discovery_otp", false, DISCOVERY_GUIDANCE_ICON_SIZE),
            "Verify your sign-in",
        );
        #[cfg(feature = "monitoring-acceptance")]
        let heading = heading.track_scroll(&state.layout.login_headings[1]);
        let card = discovery_connect_card()
            .child(heading)
            .child(discovery_description(description));
        let code = div().id("jumpserver-login-code").child(if enabled {
            state.login_otp.field("Authenticator code")
        } else {
            disabled_otp_field("Authenticator code", "Unavailable until requested.")
        });
        #[cfg(feature = "monitoring-acceptance")]
        let code = code.track_scroll(&state.layout.login_otp);
        let card = card.child(code).when(enabled, |card| {
            card.child(discovery_description(
                "Sign-in fields stay locked until you verify.",
            ))
        });
        let card = card.id("jumpserver-otp-card");
        #[cfg(feature = "monitoring-acceptance")]
        let card = card.track_scroll(&state.layout.login_card);
        card
    }

    fn jump_asset_filters(&self, state: &State, cx: &mut Context<Self>) -> Div {
        let protocol = match state.protocol_filter {
            Some(ConnectionProtocol::Ssh) => "SSH",
            Some(ConnectionProtocol::Rdp) => "RDP",
            _ => "All protocols",
        };
        let protocols = [
            (None, "All protocols"),
            (Some(ConnectionProtocol::Ssh), "SSH"),
            (Some(ConnectionProtocol::Rdp), "RDP"),
        ];
        let mut filters = div().flex().flex_wrap().gap_2();
        for (menu, value) in [
            ("protocol", protocol),
            (
                "selection",
                if state.selected_only {
                    "Selected assets"
                } else {
                    "All assets"
                },
            ),
        ] {
            let expanded = state.asset_filter_menu == Some(menu);
            let trigger = combo_box_trigger(
                ("jumpserver-filter", usize::from(menu == "selection")),
                value,
                expanded,
            )
            .on_click(cx.listener(move |app, _, _, cx| {
                if let Some(state) = app.jump_state_mut() {
                    state.asset_filter_menu =
                        (state.asset_filter_menu != Some(menu)).then_some(menu);
                    cx.notify();
                }
            }));
            let options = expanded.then(|| {
                let options = div()
                    .id((
                        "jumpserver-filter-options",
                        usize::from(menu == "selection"),
                    ))
                    .flex()
                    .flex_col();
                if menu == "protocol" {
                    options.children(protocols.into_iter().enumerate().map(
                        |(i, (protocol, label))| {
                            combo_box_option(
                                ("jumpserver-protocol-filter-option", i),
                                label,
                                state.protocol_filter == protocol,
                            )
                            .on_click(cx.listener(
                                move |app, _, _, cx| {
                                    if let Some(state) = app.jump_state_mut() {
                                        state.protocol_filter = protocol;
                                        state.asset_filter_menu = None;
                                        state
                                            .asset_scroll
                                            .0
                                            .borrow()
                                            .base_handle
                                            .set_offset(gpui::Point::default());
                                        cx.notify();
                                    }
                                },
                            ))
                        },
                    ))
                } else {
                    options.children(
                        [(false, "All assets"), (true, "Selected assets")]
                            .into_iter()
                            .map(|(selected, label)| {
                                combo_box_option(
                                    ("jumpserver-selection-filter-option", usize::from(selected)),
                                    label,
                                    state.selected_only == selected,
                                )
                                .on_click(cx.listener(
                                    move |app, _, _, cx| {
                                        if let Some(state) = app.jump_state_mut() {
                                            state.selected_only = selected;
                                            state.asset_filter_menu = None;
                                            state
                                                .asset_scroll
                                                .0
                                                .borrow()
                                                .base_handle
                                                .set_offset(gpui::Point::default());
                                            cx.notify();
                                        }
                                    },
                                ))
                            }),
                    )
                }
            });
            filters = filters.child(div().w(px(145.0)).child(combo_box(trigger, options, 145.0)));
        }
        filters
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
            .child(
                shellumi_ui::components::inventory_toolbar::inventory_progress_steps(
                    &["Connect", "Credentials", "Assets"],
                    state.step(),
                ),
            );
        if let Some(error) = &panel.issue {
            view = view.child(self.discovery_error_label(error.clone(), cx));
        }
        if panel.busy && state.inventory.is_some() {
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
            return view.child(self.jumpserver_sign_in(panel, state, cx));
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
            let visible: Vec<_> = state
                .credential_review
                .iter()
                .enumerate()
                .filter(|(_, row)| query.is_empty() || row.search_text.contains(&query))
                .map(|(index, row)| (row.representative, Some(index)))
                .collect();
            let visible_count = visible.len();
            let list = gpui::uniform_list(
                "jumpserver-credentials",
                visible_count,
                move |range, _, cx| {
                    weak.update(cx, |app, _| {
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
                                let status = if credential.password {
                                    "Not verified"
                                } else {
                                    "No password"
                                };
                                Some(
                                    jumpserver_review_row()
                                        .child(crate::ui::icon::render_icon(
                                            "public_key",
                                            false,
                                            24.0,
                                        ))
                                        .child(jumpserver_row_label(title, detail))
                                        .child(jump_cell(format!("{usage} assets"), 104.0))
                                        .child(jump_cell(status, 106.0))
                                        .child(state.row_action(position).child(jump_cell(
                                            if credential.password {
                                                "Save on host"
                                            } else {
                                                "Ask on connect"
                                            },
                                            JUMPSERVER_ACTION_WIDTH,
                                        ))),
                                )
                            })
                            .collect()
                    })
                    .unwrap_or_default()
                },
            )
            .size_full();
            let comparison = state.exact_review.as_ref();
            let authorize_compare = state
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
            let approved = state.shared_exact.values().collect::<HashSet<_>>().len();
            return view
                .child(discovery_section_title(
                    "Review credentials",
                    "Choose which verified logins become reusable identities.",
                ))
                .when(authorize_compare, |view| {
                    view.child(div().flex().flex_shrink_0().flex_wrap().items_center().gap_3().p_3().rounded_md()
                        .border_1().border_color(rgb(MacTheme::SEPARATOR)).bg(rgb(MacTheme::SURFACE))
                        .child(div().flex_1().min_w(px(240.0)).child(jumpserver_row_label(
                            if state.compare_otp_required { "Verify access to asset passwords" } else { "Compare passwords" }.into(),
                            if state.compare_otp_required {
                                "You’re already signed in. JumpServer requires a fresh code to read protected passwords."
                            } else {
                                "Compare authorized username and password pairs. Passwords are never displayed or retained by the review."
                            }.into(),
                        )))
                        .when(state.compare_otp_required, |banner| banner.child(
                            div().w(px(208.0)).max_w_full().flex_shrink_0()
                                .child(state.compare_otp.field("Password-access OTP"))
                        ))
                        .child(AppButton::sized("jumpserver-compare-passwords",
                            if state.compare_otp_required { "Verify access" }
                            else if comparison.is_some() { "Compare again" }
                            else { "Read and compare passwords" },
                            ButtonVariant::Secondary, ButtonSize::Sm)
                            .on_click(cx.listener(|app, _, _, cx| app.compare_jumpserver_credentials(cx)))))
                })
                .child(div().flex().items_end().justify_between().gap_2().flex_wrap()
                    .child(div().w(px(310.0)).max_w_full().child(TextField::new(
                        "Filter credentials", state.credential_filter.clone(),
                    )))
                    .child(div().text_xs().text_color(rgb(MacTheme::TEXT_SECONDARY)).child("Most used first · Passwords never shown")))
                .child(state.review_list().flex().flex_col().child(jump_table_header(false))
                    .child(jumpserver_review_viewport().child(review_rows)))
                .child(
                    div().flex().flex_shrink_0().flex_wrap().items_center().gap_2().border_t_1().border_color(rgb(MacTheme::SEPARATOR)).pt_2()
                        .child(jumpserver_row_label(format!("{approved} reusable identities selected"),
                            comparison.map_or_else(|| "Exact matches are grouped only after verification.".into(),
                                |result| format!("{} verified passwords · {} unavailable", result.compared, result.unavailable))))
                        .child(self.jump_restart_button(cx))
                        .child(AppButton::new("jumpserver-review-assets", "Continue to Assets", ButtonVariant::Primary)
                            .on_click(cx.listener(|app, _, _, cx| {
                                if let Some(state) = app.jump_state_mut().filter(|state| !state.compare_otp_required) {
                                    state.reviewing_assets = true;
                                    cx.notify();
                                } else {
                                    app.discovery_error("Verify password access before continuing.", cx);
                                }
                            }))),
                );
        }

        let query = panel.filter_value.clone();
        let visible = inventory
            .assets
            .iter()
            .enumerate()
            .filter(|(_, asset)| asset_in_view(asset, state, &query))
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
                        let how = match state.import_password(
                            account,
                            state
                                .source
                                .as_ref()
                                .is_some_and(Source::can_request_passwords),
                        ) {
                            ImportPassword::Ask => "Ask on connect",
                            ImportPassword::NeedsVerifiedTls => "Needs verified TLS",
                            _ if account.is_some_and(|account| {
                                state.shared_exact.contains_key(&account.id)
                            }) =>
                            {
                                "Reusable identity"
                            }
                            _ => "Save on host",
                        };
                        let account_control = if asset.accounts.len() > 1 {
                            let opened = state.asset_account_menu == Some(index);
                            div()
                                .w(px(106.0))
                                .min_w_0()
                                .child(combo_box(
                                    combo_box_trigger(
                                        ("jumpserver-asset-account", index),
                                        account_status,
                                        opened,
                                    )
                                    .on_click(cx.listener(
                                        move |app, _, _, cx| {
                                            if let Some(state) = app.jump_state_mut() {
                                                state.asset_account_menu =
                                                    (state.asset_account_menu != Some(index))
                                                        .then_some(index);
                                                cx.notify();
                                            }
                                        },
                                    )),
                                    opened.then(|| {
                                        div()
                                            .id(("jumpserver-asset-account-options", index))
                                            .children(asset.accounts.iter().enumerate().map(
                                                |(i, account)| {
                                                    combo_box_option(
                                                        ("jumpserver-inline-account", i),
                                                        format!(
                                                            "{} · {}",
                                                            account.name, account.username
                                                        ),
                                                        pick.account == Some(i),
                                                    )
                                                    .on_click(cx.listener(move |app, _, _, cx| {
                                                        app.jump_update_pick(
                                                            index,
                                                            true,
                                                            Some(i),
                                                            cx,
                                                        );
                                                        if let Some(state) = app.jump_state_mut() {
                                                            state.asset_account_menu = None;
                                                            cx.notify();
                                                        }
                                                    }))
                                                },
                                            ))
                                    }),
                                    220.0,
                                ))
                                .into_any_element()
                        } else {
                            jump_cell(account_status, 106.0).into_any_element()
                        };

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
                                    asset.address.clone(),
                                ))
                                .child(jump_cell(protocol, 104.0))
                                .child(account_control)
                                .child(jump_cell(how, 118.0))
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
        .track_scroll(state.asset_scroll.clone())
        .size_full();
        view = view
            .child(discovery_section_title(
                "Select assets",
                "Select the hosts to import. Configure a row if it needs a protocol or account.",
            ))
            .child(
                div()
                    .flex()
                    .flex_wrap()
                    .flex_shrink_0()
                    .items_end()
                    .gap_2()
                    .child(
                        div()
                            .w(px(278.0))
                            .max_w_full()
                            .child(TextField::new("Filter assets", panel.filter.clone())),
                    )
                    .child(self.jump_asset_filters(state, cx))
                    .child(div().flex_1())
                    .child(
                        AppButton::sized(
                            "jumpserver-select-ready",
                            "Select filtered assets",
                            ButtonVariant::Secondary,
                            ButtonSize::Sm,
                        )
                        .on_click(cx.listener(|app, _, _, cx| {
                            let Some(panel) = app.discovery_mut().filter(|panel| !panel.busy)
                            else {
                                return;
                            };
                            let Some(state) = &mut panel.jumpserver else {
                                return;
                            };
                            let Some(inventory) = &state.inventory else {
                                return;
                            };
                            let candidates: Vec<_> = inventory
                                .assets
                                .iter()
                                .filter(|asset| asset_in_view(asset, state, &panel.filter_value))
                                .map(|asset| {
                                    (
                                        asset.id,
                                        state
                                            .choices
                                            .get(&asset.id)
                                            .copied()
                                            .unwrap_or_else(|| default_pick(asset)),
                                    )
                                })
                                .collect();
                            state.selected.extend(candidates);
                            cx.notify();
                        })),
                    )
                    .child(
                        AppButton::sized(
                            "jumpserver-select-none",
                            "Clear selection",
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
            .child(
                state
                    .review_list()
                    .flex()
                    .flex_col()
                    .child(jump_table_header(true))
                    .child(jumpserver_review_viewport().child(if visible_count == 0 {
                        div()
                            .p_3()
                            .text_sm()
                            .child("No assets match this view.")
                            .into_any_element()
                    } else {
                        shellumi_ui::components::scrollbar::with_uniform_list_vertical_scrollbar(
                            list,
                            &state.asset_scroll,
                            state.asset_scroll_grab.clone(),
                        )
                        .into_any_element()
                    })),
            );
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
        let reusable = inventory
            .assets
            .iter()
            .filter(|asset| {
                state
                    .selected
                    .get(&asset.id)
                    .and_then(|pick| pick.account)
                    .and_then(|index| asset.accounts.get(index))
                    .is_some_and(|account| {
                        state.shared_exact.contains_key(&account.id)
                            && !state.ask.contains(&account.id)
                    })
            })
            .count();
        let with_passwords = counts.saved + counts.requested;
        let import_label = format!("Import {} assets", state.selected.len());
        let import_button = if state.selected.is_empty() || needs_review > 0 || counts.blocked > 0 {
            AppButton::disabled(import_label.clone(), ButtonSize::Sm).into_any_element()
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
                    TextField::new("Group name", panel.group.clone()).required(true),
                ))
                .when(with_passwords > 0 || counts.ask > 0, |footer| {
                    footer.child(div().text_sm().child(format!(
                        "{reusable} use reusable identities · {} save on host · {} ask on connect",
                        with_passwords.saturating_sub(reusable), counts.ask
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
                .child(div().flex().items_center().gap_2().flex_wrap()
                    .child(jumpserver_row_label(
                        format!("{} of {} assets selected", state.selected.len(), inventory.assets.len()),
                        if needs_review > 0 { format!("{needs_review} need a protocol or account") }
                        else { format!("{visible_count} matching assets") },
                    )).child(actions)),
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
                    self.desktop.preferences.animations_enabled,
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
            state.source = Some(
                Source::new(
                    "https://jump.example",
                    "",
                    &SecretString::new("fixture".into()),
                    false,
                    false,
                )
                .unwrap(),
            );
            state.compare_otp_required = true;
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
                        username: format!("operator-{i}"),
                        password: true,
                        usage: 1,
                    })
                    .collect(),
                asset_repeats: Default::default(),
                account_repeats: Default::default(),
            });
            state.credential_review = credential_review(state.inventory.as_ref().unwrap());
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
            .update(cx, |app, window, cx| {
                let state = app.jump_state_mut().unwrap();
                if !assets {
                    let bounds = state.compare_otp.input_bounds(cx);
                    assert!(bounds.size.width > px(90.0) && bounds.size.height > px(10.0));
                    assert!(
                        bounds.right() <= window.viewport_size().width
                            && bounds.bottom() <= state.layout.review_list.bounds().top()
                    );
                }
                let probe = &state.layout;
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
                        && second.size.width == first.size.width,
                    "assets={assets}, list={list:?}, first={first:?}, second={second:?}"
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
    fn jumpserver_bulk_filters_respect_query_selection_and_chosen_profile() {
        let asset = Asset {
            id: Uuid::from_u128(1),
            name: "router-012".into(),
            address: "example.test".into(),
            profiles: vec![
                (ConnectionProtocol::Ssh, 22),
                (ConnectionProtocol::Rdp, 3389),
            ],
            accounts: vec![],
            icon: None,
        };
        assert!(asset_matches_filters(
            &asset,
            "router",
            Some(ConnectionProtocol::Ssh),
            None,
            true
        ));
        assert!(!asset_matches_filters(
            &asset,
            "router",
            Some(ConnectionProtocol::Ssh),
            Some(1),
            true
        ));
        assert!(asset_matches_filters(
            &asset,
            "router",
            Some(ConnectionProtocol::Rdp),
            Some(1),
            true
        ));
        assert!(!asset_matches_filters(&asset, "router", None, None, false));
        assert!(!asset_matches_filters(&asset, "switch", None, None, true));
    }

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
