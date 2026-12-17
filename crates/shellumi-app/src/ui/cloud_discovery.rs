//! GPUI Cloud Providers connect, review and explicit vault import.
use super::managed_discovery::reviewed_ip;
use super::*;
use crate::ui::components::{
    notice_card, AppButton, ButtonSize, ButtonVariant, NoticeKind, PasswordField, TextField,
};
use gpui::{Div, SharedString, UniformListScrollHandle};
use shellumi_core::infrastructure::{
    cloud_discovery::{
        discover_cloud, AzureAuth, CloudDiscoverySource, CloudGuestOs, CloudInstance,
    },
    managed_discovery::ImportRow,
};
use shellumi_core::{ConnectionProtocol, ProtocolCapabilities, SecretString, VaultScope};
use shellumi_ui::components::{
    form::{combo_box, combo_box_option, combo_box_trigger},
    inventory_toolbar::{
        discovery_card_heading, discovery_connect_card, discovery_connect_columns,
        discovery_description, discovery_heading, discovery_source_grid, discovery_source_path,
        inventory_progress_steps, inventory_source_card, DISCOVERY_GUIDANCE_ICON_SIZE,
    },
    segmented_control::{segment, segment_navigation, segmented_group, SegmentSize},
};
use std::net::IpAddr;
use uuid::Uuid;

#[derive(Clone, Copy, PartialEq, Eq)]
enum Provider {
    Aws,
    Azure,
    DigitalOcean,
}

impl Provider {
    fn index(self) -> usize {
        match self {
            Self::Aws => 0,
            Self::Azure => 1,
            Self::DigitalOcean => 2,
        }
    }
    fn name(self) -> &'static str {
        match self {
            Self::Aws => "AWS EC2",
            Self::Azure => "Microsoft Azure",
            Self::DigitalOcean => "DigitalOcean",
        }
    }
    fn icon(self) -> &'static str {
        match self {
            Self::Aws => "provider_aws",
            Self::Azure => "provider_azure",
            Self::DigitalOcean => "provider_digitalocean",
        }
    }
    fn description(self) -> &'static str {
        match self {
            Self::Aws => "Read EC2 instances from a single AWS region.",
            Self::Azure => "Read virtual machines and their IPs from one subscription.",
            Self::DigitalOcean => "Read Droplets visible to your DigitalOcean token.",
        }
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Profile {
    Ssh,
    Rdp,
}
impl Profile {
    fn label(self) -> &'static str {
        match self {
            Self::Ssh => "SSH",
            Self::Rdp => "RDP",
        }
    }
    fn protocol(self) -> ConnectionProtocol {
        match self {
            Self::Ssh => ConnectionProtocol::Ssh,
            Self::Rdp => ConnectionProtocol::Rdp,
        }
    }
    fn key(self) -> usize {
        usize::from(self == Self::Rdp)
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Picker {
    Region,
    Os,
    Address(usize),
    Profile(usize),
    Identity(Profile),
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Choice {
    Region(&'static str),
    UseTypedRegion,
    Os(Option<CloudGuestOs>),
    Address(IpAddr),
    Profile(Profile),
    Identity(i64),
}

fn os_label(os: CloudGuestOs) -> &'static str {
    match os {
        CloudGuestOs::Linux => "Linux",
        CloudGuestOs::Windows => "Windows",
        CloudGuestOs::Unknown => "Unknown",
    }
}

fn os_icon(os: CloudGuestOs) -> Option<&'static str> {
    match os {
        CloudGuestOs::Linux => Some("os_linux"),
        CloudGuestOs::Windows => Some("os_windows"),
        CloudGuestOs::Unknown => None,
    }
}

struct Row {
    item: CloudInstance,
    addresses: Vec<(IpAddr, &'static str)>,
    address: Option<IpAddr>,
    profile: Option<Profile>,
    checked: bool,
}

impl Row {
    fn new(item: CloudInstance) -> Self {
        let options = Self::addresses(&item);
        let address = (options.len() == 1).then(|| options[0].0);
        let profile = match item.os {
            CloudGuestOs::Linux => Some(Profile::Ssh),
            CloudGuestOs::Windows => Some(Profile::Rdp),
            CloudGuestOs::Unknown => None,
        };
        Self {
            item,
            addresses: options,
            address,
            profile,
            checked: false,
        }
    }

    fn addresses(item: &CloudInstance) -> Vec<(IpAddr, &'static str)> {
        let mut options = Vec::new();
        for (ips, label) in [
            (&item.private_ips, "Private IP"),
            (&item.public_ips, "Public IP"),
            (&item.unclassified_ips, "Reported IP"),
        ] {
            for ip in ips {
                if let Some(ip) = reviewed_ip(&ip.to_string()) {
                    if !options.iter().any(|(stored, _)| *stored == ip) {
                        options.push((ip, label));
                    }
                }
            }
        }
        options
    }

    fn ready(&self) -> bool {
        self.address.is_some() && self.profile.is_some()
    }

    fn matches(&self, query: &str, os: Option<CloudGuestOs>, hide_empty: bool) -> bool {
        os.is_none_or(|os| self.item.os == os)
            && (!hide_empty || !self.addresses.is_empty())
            && (query.is_empty()
                || self.item.name.to_lowercase().contains(query)
                || self
                    .item
                    .location
                    .as_ref()
                    .is_some_and(|s| s.to_lowercase().contains(query))
                || self
                    .addresses
                    .iter()
                    .any(|(ip, _)| ip.to_string().contains(query)))
    }

    fn import(&self) -> Option<ImportRow> {
        if !self.checked {
            return None;
        }
        let profile = self.profile?;
        Some(ImportRow {
            stable_id: format!("cloud:{}", self.item.id),
            name: self.item.name.clone(),
            host: None,
            address: self.address?,
            os_icon: os_icon(self.item.os).map(str::to_owned),
            ssh: profile == Profile::Ssh,
            rdp: profile == Profile::Rdp,
        })
    }
}

pub(crate) struct CloudPanel {
    id: Uuid,
    scope: VaultScope,
    provider: Provider,
    region: Entity<TextInput>,
    access_key: Entity<TextInput>,
    subscription: Entity<TextInput>,
    tenant: Entity<TextInput>,
    client_id: Entity<TextInput>,
    secret: Entity<TextInput>,
    session: Entity<TextInput>,
    token: Entity<TextInput>,
    filter: Entity<TextInput>,
    group: Entity<TextInput>,
    azure_token: bool,
    auth_focus: [gpui::FocusHandle; 2],
    picker_focus: gpui::FocusHandle,
    picker: Option<(Picker, usize)>,
    scroll: UniformListScrollHandle,
    filter_os: Option<CloudGuestOs>,
    hide_empty: bool,
    result: Option<Vec<Row>>,
    settings: bool,
    identities: [Option<i64>; 2],
    busy: bool,
    issue: Option<String>,
    imported: Option<(usize, String)>,
    #[cfg(feature = "monitoring-acceptance")]
    guide_heading_bounds: gpui::ScrollHandle,
}

fn input(
    cx: &mut Context<Shellumi>,
    name: &'static str,
    initial: &'static str,
) -> Entity<TextInput> {
    cx.new(|cx| TextInput::new(cx, initial, name))
}
fn masked(cx: &mut Context<Shellumi>, name: &'static str) -> Entity<TextInput> {
    cx.new(|cx| TextInput::new(cx, "", name).masked())
}

impl CloudPanel {
    pub(super) fn motion_id(&self) -> gpui::ElementId {
        (self.provider.name(), usize::from(self.result.is_some())).into()
    }

    fn new(provider: Provider, scope: VaultScope, cx: &mut Context<Shellumi>) -> Self {
        let filter = input(cx, "Search name, IP, or location", "");
        let group = input(cx, "Name the destination group", "");
        cx.observe(&filter, |app, input, cx| {
            if let Some(panel) = app.cloud_mut().filter(|panel| panel.filter == input) {
                panel.picker = None;
                panel.scroll.scroll_to_item(0, gpui::ScrollStrategy::Top);
                cx.notify();
            }
        })
        .detach();
        cx.observe(&group, |app, input, cx| {
            if app.cloud_mut().is_some_and(|panel| panel.group == input) {
                cx.notify();
            }
        })
        .detach();
        Self {
            id: Uuid::new_v4(),
            scope,
            provider,
            region: input(cx, "e.g. us-east-1", "us-east-1"),
            access_key: input(cx, "AWS access key ID", ""),
            subscription: input(cx, "Subscription UUID", ""),
            tenant: input(cx, "Tenant UUID", ""),
            client_id: input(cx, "Application (client) UUID", ""),
            secret: masked(cx, "Enter the secret"),
            session: masked(cx, "Optional for long-lived credentials"),
            token: masked(cx, "Enter the access token"),
            filter,
            group,
            azure_token: false,
            auth_focus: std::array::from_fn(|_| cx.focus_handle().tab_stop(true)),
            picker_focus: cx.focus_handle(),
            picker: None,
            scroll: UniformListScrollHandle::new(),
            filter_os: None,
            hide_empty: false,
            result: None,
            settings: false,
            identities: [None, None],
            busy: false,
            issue: None,
            imported: None,
            #[cfg(feature = "monitoring-acceptance")]
            guide_heading_bounds: gpui::ScrollHandle::new(),
        }
    }

    fn clear_secrets(&self, cx: &mut Context<Shellumi>) {
        for field in [&self.secret, &self.session, &self.token] {
            field.update(cx, |input, cx| input.clear_secret(cx));
        }
    }

    fn query(&self, cx: &Context<Shellumi>) -> String {
        self.filter.read(cx).value().trim().to_lowercase()
    }

    fn visible(&self, cx: &Context<Shellumi>) -> Vec<usize> {
        let query = self.query(cx);
        self.result
            .iter()
            .flatten()
            .enumerate()
            .filter_map(|(i, row)| {
                row.matches(&query, self.filter_os, self.hide_empty)
                    .then_some(i)
            })
            .collect()
    }
}

enum Credentials {
    Aws {
        region: String,
        key: SecretString,
        secret: SecretString,
        session: SecretString,
    },
    AzurePrincipal {
        subscription: String,
        tenant: String,
        client: String,
        secret: SecretString,
    },
    AzureToken {
        subscription: String,
        token: SecretString,
    },
    DigitalOcean {
        token: SecretString,
    },
}

impl Credentials {
    fn from_panel(p: &CloudPanel, cx: &Context<Shellumi>) -> Result<Self, &'static str> {
        let value = |f: &Entity<TextInput>| f.read(cx).value().trim().to_owned();
        let secret = |f: &Entity<TextInput>| SecretString::new(f.read(cx).value().to_owned());
        let present = |f: &Entity<TextInput>| !f.read(cx).value().trim().is_empty();
        match p.provider {
            Provider::Aws if present(&p.region) && present(&p.access_key) && present(&p.secret) => {
                Ok(Self::Aws {
                    region: value(&p.region),
                    key: SecretString::new(value(&p.access_key)),
                    secret: secret(&p.secret),
                    session: secret(&p.session),
                })
            }
            Provider::Azure if p.azure_token && present(&p.subscription) && present(&p.token) => {
                Ok(Self::AzureToken {
                    subscription: value(&p.subscription),
                    token: secret(&p.token),
                })
            }
            Provider::Azure
                if !p.azure_token
                    && present(&p.subscription)
                    && present(&p.tenant)
                    && present(&p.client_id)
                    && present(&p.secret) =>
            {
                Ok(Self::AzurePrincipal {
                    subscription: value(&p.subscription),
                    tenant: value(&p.tenant),
                    client: value(&p.client_id),
                    secret: secret(&p.secret),
                })
            }
            Provider::DigitalOcean if present(&p.token) => Ok(Self::DigitalOcean {
                token: secret(&p.token),
            }),
            _ => Err("Fill in the required cloud connection fields."),
        }
    }

    fn source(&self) -> CloudDiscoverySource<'_> {
        match self {
            Self::Aws {
                region,
                key,
                secret,
                session,
            } => CloudDiscoverySource::Aws {
                region,
                access_key_id: key.expose_secret(),
                secret_access_key: secret.expose_secret(),
                session_token: (!session.expose_secret().is_empty())
                    .then_some(session.expose_secret()),
            },
            Self::AzurePrincipal {
                subscription,
                tenant,
                client,
                secret,
            } => CloudDiscoverySource::Azure {
                subscription_id: subscription,
                auth: AzureAuth::ClientCredentials {
                    tenant_id: tenant,
                    client_id: client,
                    client_secret: secret.expose_secret(),
                },
            },
            Self::AzureToken {
                subscription,
                token,
            } => CloudDiscoverySource::Azure {
                subscription_id: subscription,
                auth: AzureAuth::AccessToken(token.expose_secret()),
            },
            Self::DigitalOcean { token } => CloudDiscoverySource::DigitalOcean {
                token: token.expose_secret(),
            },
        }
    }
}

impl Shellumi {
    fn cloud_mut(&mut self) -> Option<&mut CloudPanel> {
        let scope = self.current_vault_scope();
        let modal = self.infra_modal.as_mut()?;
        if modal.active_tab != InfraModalTab::Providers || self.page != Some("Integrations") {
            return None;
        }
        modal.cloud.as_mut().filter(|panel| panel.scope == scope)
    }

    fn choose_cloud(&mut self, provider: Option<Provider>, cx: &mut Context<Self>) {
        let scope = self.current_vault_scope();
        let Some(modal) = self
            .infra_modal
            .as_mut()
            .filter(|m| m.active_tab == InfraModalTab::Providers)
        else {
            return;
        };
        if modal
            .cloud
            .as_ref()
            .is_some_and(|p| p.scope == scope && p.busy)
        {
            return;
        }
        if let Some(p) = modal.cloud.take() {
            p.clear_secrets(cx);
        }
        modal.cloud = provider.map(|provider| CloudPanel::new(provider, scope, cx));
        cx.notify();
    }

    fn pick_cloud_auth(&mut self, token: bool, cx: &mut Context<Self>) {
        if let Some(p) = self
            .cloud_mut()
            .filter(|p| !p.busy && p.result.is_none() && p.azure_token != token)
        {
            p.clear_secrets(cx);
            p.azure_token = token;
            p.picker = None;
            p.issue = None;
            cx.notify();
        }
    }

    fn read_cloud_inventory(&mut self, cx: &mut Context<Self>) {
        let Some(p) = self.cloud_mut().filter(|p| !p.busy && p.result.is_none()) else {
            return;
        };
        let request = match Credentials::from_panel(p, cx) {
            Ok(request) => request,
            Err(error) => {
                p.issue = Some(error.into());
                cx.notify();
                return;
            }
        };
        p.clear_secrets(cx);
        p.access_key.update(cx, |f, cx| f.set_value("", cx));
        p.picker = None;
        p.issue = None;
        p.busy = true;
        let id = p.id;
        let provider = p.provider;
        cx.notify();
        let task = cx.background_executor().spawn(async move {
            let runtime = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .map_err(|_| "Could not start cloud discovery.".to_owned())?;
            runtime
                .block_on(discover_cloud(request.source()))
                .map_err(|e| e.to_string())
        });
        cx.spawn(async move |app, cx| {
            let result = task.await;
            let _ = app.update(cx, |app, cx| {
                let scope = app.current_vault_scope();
                let Some(p) = app
                    .infra_modal
                    .as_mut()
                    .and_then(|m| m.cloud.as_mut())
                    .filter(|p| p.id == id && p.scope == scope)
                else {
                    return;
                };
                p.busy = false;
                match result {
                    Ok(rows) => {
                        tracing::debug!(
                            provider = provider.name(),
                            count = rows.len(),
                            "Cloud inventory ready for review"
                        );
                        p.result = Some(rows.into_iter().map(Row::new).collect());
                    }
                    Err(error) => {
                        tracing::warn!(
                            provider = provider.name(),
                            "Cloud inventory read did not complete"
                        );
                        p.issue = Some(error);
                    }
                }
                cx.notify();
            });
        })
        .detach();
    }

    fn import_cloud_inventory(&mut self, cx: &mut Context<Self>) {
        let scope = self.current_vault_scope();
        let authorized = !self.is_active_vault_remote();
        let path = self.active_vault_db_path();
        let key = self.active_vault_keys.get(&scope.vault_id).cloned();
        let Some(p) = self.cloud_mut().filter(|p| !p.busy && p.imported.is_none()) else {
            return;
        };
        let group = p.group.read(cx).value().trim().to_owned();
        let rows: Vec<_> = p.result.iter().flatten().filter_map(Row::import).collect();
        let [ssh, rdp] = p.identities;
        let missing_identity = (ssh.is_none() && rows.iter().any(|r| r.ssh))
            || (rdp.is_none() && rows.iter().any(|r| r.rdp));
        let error = if !authorized {
            Some("Cloud import needs an unlocked personal vault.")
        } else if path.is_none() || key.is_none() {
            Some("Unlock the active vault before importing profiles.")
        } else if group.is_empty() || rows.is_empty() {
            Some("Name the group and select at least one ready host.")
        } else if missing_identity {
            p.settings = true;
            Some("Choose a vault identity for each selected connection type in Import settings.")
        } else {
            None
        };
        if let Some(error) = error {
            p.issue = Some(error.into());
            cx.notify();
            return;
        }
        let (Some(path), Some(key)) = (path, key) else {
            return;
        };
        p.busy = true;
        p.picker = None;
        p.issue = None;
        let id = p.id;
        cx.notify();
        let group_name = group.clone();
        let task = cx.background_executor().spawn(async move {
            let runtime = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .map_err(|_| "Could not start the inventory import.".to_owned())?;
            runtime.block_on(async {
                let mut store = HostStore::open_with_key(&path, Some(&key))
                    .await
                    .map_err(|_| "Could not open the vault.".to_owned())?;
                store.set_vault_id(
                    shellumi_core::VaultId::new(&scope.vault_id)
                        .map_err(|_| "Invalid vault.".to_owned())?,
                );
                store
                    .import_managed_discovery(&group_name, ssh, rdp, &rows)
                    .await
                    .map_err(|e| e.to_string())
            })
        });
        cx.spawn(async move |app, cx| {
            let result = task.await;
            let _ = app.update(cx, |app, cx| {
                let scope = app.current_vault_scope();
                let Some(p) = app
                    .infra_modal
                    .as_mut()
                    .and_then(|m| m.cloud.as_mut())
                    .filter(|p| p.id == id && p.scope == scope)
                else {
                    return;
                };
                p.busy = false;
                match result {
                    Ok(n) => {
                        tracing::info!(count = n, "Imported reviewed cloud profiles");
                        p.imported = Some((n, group));
                        app.load_hosts(cx);
                    }
                    Err(error) => {
                        tracing::warn!("Cloud import did not commit");
                        p.issue = Some(error);
                    }
                }
                cx.notify();
            });
        })
        .detach();
    }
}

fn subtle(s: impl Into<SharedString>) -> Div {
    div()
        .text_sm()
        .text_color(rgb(MacTheme::TEXT_SECONDARY))
        .child(s.into())
}
fn card() -> Div {
    div()
        .min_w_0()
        .flex()
        .flex_col()
        .gap_3()
        .p_4()
        .rounded_lg()
        .border_1()
        .border_color(rgb(MacTheme::BORDER))
        .bg(rgb(MacTheme::SURFACE))
}
fn button(
    id: impl Into<gpui::ElementId>,
    label: impl Into<SharedString>,
    kind: ButtonVariant,
) -> gpui::Stateful<Div> {
    AppButton::control(id, kind, ButtonSize::Sm, false).child(label.into())
}
fn field() -> Div {
    div().flex_1().min_w(px(182.0))
}
fn fields() -> Div {
    div().flex().flex_wrap().gap_3()
}
fn profile_label(row: &Row) -> &'static str {
    row.profile.map_or("Choose type", Profile::label)
}

impl Shellumi {
    fn apply_cloud_choice(
        &mut self,
        id: Uuid,
        picker: Picker,
        value: Choice,
        cx: &mut Context<Self>,
    ) {
        let Some(p) = self
            .cloud_mut()
            .filter(|p| p.id == id && !p.busy && p.picker.is_some_and(|(key, _)| key == picker))
        else {
            return;
        };
        p.picker = None;
        match (picker, value) {
            (Picker::Region, Choice::Region(region)) => {
                p.region.update(cx, |f, cx| f.set_value(region, cx))
            }
            (Picker::Os, Choice::Os(os)) => {
                p.filter_os = os;
                p.scroll.scroll_to_item(0, gpui::ScrollStrategy::Top);
            }
            (Picker::Address(i), Choice::Address(ip)) => {
                if let Some(row) = p.result.as_mut().and_then(|rows| rows.get_mut(i)) {
                    row.address = Some(ip);
                    row.checked = false;
                }
            }
            (Picker::Profile(i), Choice::Profile(profile)) => {
                if let Some(row) = p
                    .result
                    .as_mut()
                    .and_then(|rows| rows.get_mut(i))
                    .filter(|r| r.item.os == CloudGuestOs::Unknown)
                {
                    row.profile = Some(profile);
                    row.checked = false;
                }
            }
            (Picker::Identity(profile), Choice::Identity(identity)) => {
                p.identities[profile.key()] = Some(identity)
            }
            _ => (),
        }
        cx.notify();
    }

    fn cloud_picker(
        &self,
        p: &CloudPanel,
        picker: Picker,
        label: impl Into<SharedString>,
        options: Vec<(Choice, String)>,
        width: f32,
        cx: &mut Context<Self>,
    ) -> Div {
        let id = p.id;
        let active = p.picker.filter(|(key, _)| *key == picker);
        let editable_region = picker == Picker::Region;
        let count = options.len();
        let show_picker = !p.busy && p.imported.is_none() && (count > 0 || editable_region);
        let anchor_id = match picker {
            Picker::Region => ("cloud-region-picker", 0),
            Picker::Os => ("cloud-os-picker", 0),
            Picker::Address(i) => ("cloud-address-picker", i),
            Picker::Profile(i) => ("cloud-profile-picker", i),
            Picker::Identity(profile) => ("cloud-identity-picker", profile.key()),
        };
        let trigger = combo_box_trigger(anchor_id, label, active.is_some())
            .when(show_picker, |button| {
                button.on_click(cx.listener(move |app, _, window, cx| {
                    let Some(p) = app.cloud_mut().filter(|p| p.id == id && !p.busy) else {
                        return;
                    };
                    if p.picker.is_some_and(|(key, _)| key == picker) {
                        p.picker = None;
                    } else {
                        p.picker = Some((picker, 0));
                        p.picker_focus.focus(window);
                    }
                    cx.notify();
                }))
            })
            .when(!show_picker, |button| button.opacity(0.55));
        let menu = active.filter(|_| show_picker).map(|(_, highlight)| {
            let choices = options
                .iter()
                .map(|(choice, _)| *choice)
                .collect::<Vec<_>>();
            let mut menu = div()
                .id(("cloud-select-menu", anchor_id.1))
                .track_focus(&p.picker_focus)
                .on_mouse_down_out(cx.listener(move |app, _, _, cx| {
                    if let Some(p) = app.cloud_mut().filter(|p| p.id == id) {
                        p.picker = None;
                        cx.notify();
                    }
                }))
                .on_key_down(cx.listener(move |app, event: &gpui::KeyDownEvent, _, cx| {
                    let Some(p) = app.cloud_mut().filter(|p| p.id == id && !p.busy) else {
                        return;
                    };
                    let Some((current, position)) =
                        p.picker.filter(|(current, _)| *current == picker)
                    else {
                        return;
                    };
                    match event.keystroke.key.as_str() {
                        "down" if count > 0 => {
                            p.picker = Some((current, (position + 1).min(count - 1)))
                        }
                        "up" => p.picker = Some((current, position.saturating_sub(1))),
                        "escape" => p.picker = None,
                        "enter" => {
                            if let Some(choice) = choices.get(position).copied() {
                                app.apply_cloud_choice(id, picker, choice, cx);
                            }
                        }
                        _ => return,
                    }
                    cx.stop_propagation();
                    cx.notify();
                }));
            if editable_region {
                menu = menu.child(TextField::new("Custom region", p.region.clone()));
            }
            for (i, (choice, label)) in options.into_iter().enumerate() {
                menu = menu.child(
                    combo_box_option(("cloud-select-choice", i), label, i == highlight).on_click(
                        cx.listener(move |app, _, _, cx| {
                            app.apply_cloud_choice(id, picker, choice, cx)
                        }),
                    ),
                );
            }
            menu
        });
        combo_box(trigger, menu, width)
    }

    pub(super) fn render_cloud_discovery(
        &self,
        panel: Option<&CloudPanel>,
        source_focus: &[gpui::FocusHandle; 3],
        source_layout: Option<&[gpui::ScrollHandle; 3]>,
        cx: &mut Context<Self>,
    ) -> Div {
        let Some(p) = panel.filter(|p| p.scope == self.current_vault_scope()) else {
            let mut cards = discovery_source_grid();
            for provider in [Provider::Aws, Provider::Azure, Provider::DigitalOcean] {
                let scope = match provider {
                    Provider::Aws => "One AWS region",
                    Provider::Azure => "One Azure subscription",
                    Provider::DigitalOcean => "Droplets visible to your token",
                };
                let metrics = source_layout.filter(|_| provider == Provider::Aws);
                cards = cards.child(
                    inventory_source_card(
                        ("cloud-source", provider.index()),
                        &source_focus[provider.index()],
                        crate::ui::icon::render_icon(provider.icon(), false, 36.0),
                        provider.name(),
                        provider.description(),
                        scope,
                        metrics.map(|layout| &layout[1]),
                    )
                    .when_some(metrics, |card, layout| card.track_scroll(&layout[0]))
                    .on_click(
                        cx.listener(move |app, _, _, cx| app.choose_cloud(Some(provider), cx)),
                    )
                    .on_key_down(cx.listener(
                        move |app, event: &gpui::KeyDownEvent, _, cx| {
                            if !event.keystroke.modifiers.modified()
                                && matches!(event.keystroke.key.as_str(), "enter" | "space")
                            {
                                app.choose_cloud(Some(provider), cx);
                                cx.stop_propagation();
                            }
                        },
                    )),
                );
            }
            let notice = div()
                .id("cloud-discovery-read-only")
                .w(px(954.0))
                .max_w_full()
                .flex_shrink_0()
                .child(notice_card(
                    NoticeKind::Info,
                    None,
                    "Read-only discovery. Nothing is saved until you review and import.",
                ))
                .when_some(source_layout, |element, layout| {
                    element.track_scroll(&layout[2])
                });
            return div().flex().flex_1().min_h_0().child(
                div()
                    .id("cloud-provider-cards")
                    .flex()
                    .flex_col()
                    .flex_1()
                    .min_h_0()
                    .gap_3()
                    .overflow_y_scroll()
                    .child(discovery_heading(
                        "Connect to a cloud provider",
                        "Read an inventory, review addresses, and choose which hosts to import.",
                    ))
                    .child(cards)
                    .child(notice),
            );
        };
        let reviewing = p.result.is_some();
        let top = div()
            .flex()
            .flex_col()
            .gap_2()
            .flex_shrink_0()
            .child(discovery_source_path(
                "Cloud Providers",
                p.provider.name(),
                Some(if p.busy {
                    AppButton::disabled("Change provider", ButtonSize::Sm).into_any_element()
                } else {
                    button(
                        "cloud-change-provider",
                        "Change provider",
                        ButtonVariant::Secondary,
                    )
                    .on_click(cx.listener(|app, _, _, cx| app.choose_cloud(None, cx)))
                    .into_any_element()
                }),
            ))
            .child(inventory_progress_steps(
                &["Connect", "Review & import"],
                usize::from(reviewing),
            ));
        div()
            .flex()
            .flex_col()
            .flex_1()
            .min_h_0()
            .min_w_0()
            .gap_3()
            .child(top)
            .when_some(p.issue.as_ref(), |root, issue| {
                root.child(notice_card(NoticeKind::Error, None, issue.clone()))
            })
            .child(if reviewing {
                self.render_cloud_review(p, cx)
            } else {
                self.render_cloud_connect(p, cx)
            })
    }

    fn render_cloud_connect(&self, p: &CloudPanel, cx: &mut Context<Self>) -> Div {
        let mut form = discovery_connect_card().child(
            div()
                .w_full()
                .min_w_0()
                .flex()
                .items_center()
                .gap_3()
                .child(div().flex_shrink_0().child(crate::ui::icon::render_icon(
                    p.provider.icon(),
                    false,
                    40.0,
                )))
                .child(discovery_heading(p.provider.name(), p.provider.description()).flex_1()),
        );
        if p.busy {
            form = form.child(notice_card(NoticeKind::Info, None, "Reading inventory…"));
        } else {
            form = match p.provider {
                Provider::Aws => {
                    let regions =
                        std::iter::once((Choice::UseTypedRegion, "Use typed region".to_owned()))
                            .chain(
                                [
                                    "us-east-1",
                                    "us-east-2",
                                    "us-west-1",
                                    "us-west-2",
                                    "eu-west-1",
                                    "eu-central-1",
                                    "ap-southeast-1",
                                    "ap-northeast-1",
                                ]
                                .into_iter()
                                .map(|r| (Choice::Region(r), r.to_owned())),
                            )
                            .collect();
                    form.child(
                        fields()
                            .child(field().flex().flex_col().gap_1().child("Region *").child(
                                self.cloud_picker(
                                    p,
                                    Picker::Region,
                                    p.region.read(cx).value().to_owned(),
                                    regions,
                                    240.0,
                                    cx,
                                ),
                            ))
                            .child(
                                field().child(
                                    TextField::new("Access key ID", p.access_key.clone())
                                        .required(true),
                                ),
                            ),
                    )
                    .child(
                        fields()
                            .child(
                                field().child(
                                    PasswordField::new("Secret access key", p.secret.clone())
                                        .required(true),
                                ),
                            )
                            .child(
                                field().child(
                                    PasswordField::new("Session token", p.session.clone())
                                        .helper(Some("Required for temporary AWS credentials.")),
                                ),
                            ),
                    )
                    .child(subtle(
                        "Use a credential with permission to describe EC2 instances.",
                    ))
                }
                Provider::Azure => {
                    let mut auth =
                        segmented_group("cloud-azure-auth", SegmentSize::Standard).max_w(px(340.0));
                    for (i, name) in ["Service principal", "ARM access token"]
                        .into_iter()
                        .enumerate()
                    {
                        let token = i == 1;
                        auth = auth.child(
                            segment(
                                ("cloud-azure-auth-choice", i),
                                name,
                                SegmentSize::Standard,
                                token == p.azure_token,
                                i == 0,
                                true,
                                &p.auth_focus[i],
                            )
                            .on_click(
                                cx.listener(move |app, _, _, cx| app.pick_cloud_auth(token, cx)),
                            )
                            .on_key_down(cx.listener(
                                move |app, event: &gpui::KeyDownEvent, window, cx| {
                                    if event.keystroke.modifiers.modified() {
                                        return;
                                    }
                                    if let Some(next) =
                                        segment_navigation(i, 2, &event.keystroke.key)
                                    {
                                        app.pick_cloud_auth(next == 1, cx);
                                        if let Some(p) = app.cloud_mut() {
                                            p.auth_focus[next].focus(window);
                                        }
                                        cx.stop_propagation();
                                    }
                                },
                            )),
                        );
                    }
                    form = form.child(subtle("Authentication")).child(auth);
                    if p.azure_token {
                        form.child(
                            fields()
                                .child(
                                    field().child(
                                        TextField::new("Subscription ID", p.subscription.clone())
                                            .required(true),
                                    ),
                                )
                                .child(
                                    field().child(
                                        PasswordField::new("ARM access token", p.token.clone())
                                            .required(true),
                                    ),
                                ),
                        )
                        .child(subtle(
                            "Use a current token issued for Azure Resource Manager.",
                        ))
                    } else {
                        form.child(
                            fields()
                                .child(
                                    field().child(
                                        TextField::new("Subscription ID", p.subscription.clone())
                                            .required(true),
                                    ),
                                )
                                .child(field().child(
                                    TextField::new("Tenant ID", p.tenant.clone()).required(true),
                                )),
                        )
                        .child(
                            fields()
                                .child(field().child(
                                    TextField::new("Client ID", p.client_id.clone()).required(true),
                                ))
                                .child(
                                    field().child(
                                        PasswordField::new("Client secret", p.secret.clone())
                                            .required(true),
                                    ),
                                ),
                        )
                        .child(subtle(
                            "Use a service principal with inventory read access.",
                        ))
                    }
                }
                Provider::DigitalOcean => form
                    .child(PasswordField::new("API token", p.token.clone()).required(true))
                    .child(subtle("A token with Droplet read access is enough.")),
            };
        }
        let guide_heading = discovery_card_heading(
            crate::ui::icon::render_icon(
                "discovery_credentials",
                false,
                DISCOVERY_GUIDANCE_ICON_SIZE,
            ),
            "Credentials stay separate",
        );
        #[cfg(feature = "monitoring-acceptance")]
        let guide_heading = guide_heading.track_scroll(&p.guide_heading_bounds);
        let aside = discovery_connect_card().child(guide_heading)
            .child(discovery_description("The cloud credential only reads inventory. It is not saved or used to connect to guests."))
            .child(discovery_description("Choose vault SSH or RDP identities in Import settings."));
        div()
            .flex()
            .flex_col()
            .flex_1()
            .min_h_0()
            .gap_3()
            .child(
                div()
                    .id("cloud-connect-body")
                    .flex_1()
                    .min_h_0()
                    .overflow_y_scroll()
                    .child(discovery_connect_columns(form, aside, false)),
            )
            .child(
                div()
                    .flex()
                    .flex_wrap()
                    .flex_shrink_0()
                    .items_center()
                    .justify_between()
                    .gap_3()
                    .border_t_1()
                    .border_color(rgb(MacTheme::BORDER))
                    .pt_3()
                    .child(subtle(
                        "Credentials are used only for this read. HTTPS verification is required.",
                    ))
                    .child(if p.busy {
                        AppButton::disabled("Reading inventory…", ButtonSize::Md).into_any_element()
                    } else {
                        AppButton::new("cloud-read", "Read inventory", ButtonVariant::Primary)
                            .on_click(cx.listener(|app, _, _, cx| app.read_cloud_inventory(cx)))
                            .into_any_element()
                    }),
            )
    }
}

fn table_line() -> Div {
    div()
        .w_full()
        .h(px(48.0))
        .flex()
        .items_center()
        .gap_2()
        .px_2()
        .border_b_1()
        .border_color(rgb(MacTheme::BORDER))
}
fn host_col() -> Div {
    div()
        .flex_1()
        .min_w_0()
        .flex()
        .gap_2()
        .items_center()
        .overflow_hidden()
}
fn os_col() -> Div {
    div().w(px(90.0)).flex_shrink_0()
}
fn ip_col() -> Div {
    div().w(px(162.0)).flex_shrink_0()
}
fn location_col() -> Div {
    div().w(px(102.0)).flex_shrink_0().truncate()
}
fn profile_col() -> Div {
    div().w(px(114.0)).flex_shrink_0()
}
fn check_col() -> Div {
    div().w(px(29.0)).flex_shrink_0()
}
fn table_head() -> Div {
    table_line()
        .h(px(34.0))
        .flex_shrink_0()
        .bg(rgb(MacTheme::SURFACE))
        .text_xs()
        .font_weight(FontWeight::SEMIBOLD)
        .text_color(rgb(MacTheme::TEXT_SECONDARY))
        .child(check_col())
        .child(host_col().child("HOST"))
        .child(os_col().child("OS"))
        .child(ip_col().child("ADDRESS"))
        .child(location_col().child("LOCATION"))
        .child(profile_col().child("IMPORT AS"))
}

impl Shellumi {
    fn cloud_identities(&self, p: &CloudPanel, profile: Profile, cx: &mut Context<Self>) -> Div {
        let options: Vec<_> = self
            .identities
            .iter()
            .filter(|i| {
                ProtocolCapabilities::for_protocol(profile.protocol())
                    .is_auth_method_compatible(&i.auth_method)
            })
            .map(|i| (Choice::Identity(i.id), i.name.clone()))
            .collect();
        let label = options
            .iter()
            .find(|(choice, _)| {
                p.identities[profile.key()].is_some_and(|id| *choice == Choice::Identity(id))
            })
            .map_or_else(
                || {
                    if options.is_empty() {
                        "No compatible vault identity".to_owned()
                    } else {
                        "Select a vault identity".to_owned()
                    }
                },
                |(_, name)| name.clone(),
            );
        field()
            .flex()
            .flex_col()
            .gap_1()
            .child(subtle(format!("{} identity", profile.label())))
            .child(self.cloud_picker(p, Picker::Identity(profile), label, options, 240.0, cx))
    }

    fn render_cloud_review(&self, p: &CloudPanel, cx: &mut Context<Self>) -> Div {
        let rows = p.result.as_deref().unwrap_or(&[]);
        let visible = p.visible(cx);
        let selected = rows.iter().filter(|r| r.checked && r.ready()).count();
        let no_ip = rows.iter().filter(|r| r.addresses.is_empty()).count();
        let ambiguous_ip = rows
            .iter()
            .filter(|r| r.address.is_none() && !r.addresses.is_empty())
            .count();
        let id = p.id;
        let interactive = !p.busy && p.imported.is_none();

        let os_options = [
            None,
            Some(CloudGuestOs::Linux),
            Some(CloudGuestOs::Windows),
            Some(CloudGuestOs::Unknown),
        ]
        .into_iter()
        .map(|v| {
            (
                Choice::Os(v),
                v.map_or("All operating systems", os_label).to_owned(),
            )
        })
        .collect();
        let heading_row = div()
            .flex()
            .flex_wrap()
            .justify_between()
            .items_center()
            .gap_2()
            .flex_shrink_0()
            .child(
                discovery_heading(
                    "Review discovered hosts",
                    "Choose an address and connection type, then select the hosts to import.",
                )
                .w(px(485.0))
                .max_w_full()
                .flex_1()
                .min_w(px(260.0)),
            )
            .child(
                button(
                    "cloud-import-settings",
                    "Import settings",
                    ButtonVariant::Secondary,
                )
                .on_click(cx.listener(move |app, _, _, cx| {
                    if let Some(p) = app.cloud_mut().filter(|p| p.id == id && !p.busy) {
                        p.settings = !p.settings;
                        p.picker = None;
                        cx.notify();
                    }
                })),
            );
        let filters = div()
            .flex()
            .flex_wrap()
            .items_center()
            .gap_2()
            .flex_shrink_0()
            .child(div().w(px(248.0)).max_w_full().child(p.filter.clone()))
            .child(div().w(px(174.0)).child(self.cloud_picker(
                p,
                Picker::Os,
                p.filter_os.map_or("All operating systems", os_label),
                os_options,
                205.0,
                cx,
            )))
            .child(
                AppButton::control(
                    "cloud-hide-no-ip",
                    ButtonVariant::Secondary,
                    ButtonSize::Sm,
                    p.hide_empty,
                )
                .child(if p.hide_empty {
                    "✓ Hide hosts without IP"
                } else {
                    "Hide hosts without IP"
                })
                .on_click(cx.listener(move |app, _, _, cx| {
                    if let Some(p) = app.cloud_mut().filter(|p| p.id == id && !p.busy) {
                        p.hide_empty = !p.hide_empty;
                        p.picker = None;
                        p.scroll.scroll_to_item(0, gpui::ScrollStrategy::Top);
                        cx.notify();
                    }
                })),
            )
            .child(div().flex_1())
            .when(interactive, |bar| {
                bar.child(
                    button(
                        "cloud-select-ready",
                        "Select ready hosts",
                        ButtonVariant::Secondary,
                    )
                    .on_click(cx.listener(move |app, _, _, cx| {
                        if let Some(p) = app.cloud_mut().filter(|p| p.id == id && !p.busy) {
                            let shown = p.visible(cx);
                            if let Some(rows) = p.result.as_mut() {
                                for i in shown {
                                    if rows[i].ready() {
                                        rows[i].checked = true;
                                    }
                                }
                            }
                            p.picker = None;
                            cx.notify();
                        }
                    })),
                )
                .child(
                    button("cloud-clear-selection", "Clear", ButtonVariant::Secondary).on_click(
                        cx.listener(move |app, _, _, cx| {
                            if let Some(p) = app.cloud_mut().filter(|p| p.id == id && !p.busy) {
                                for row in p.result.iter_mut().flatten() {
                                    row.checked = false;
                                }
                                p.picker = None;
                                cx.notify();
                            }
                        }),
                    ),
                )
            });
        let has_results = !visible.is_empty();
        let weak = cx.entity().downgrade();
        let list = gpui::uniform_list(
            ("cloud-inventory-results", p.filter.entity_id()),
            visible.len(),
            move |range, _, cx| {
                weak.update(cx, |app, cx| {
                    let Some(p) = app
                        .infra_modal
                        .as_ref()
                        .and_then(|m| m.cloud.as_ref())
                        .filter(|p| p.id == id && p.scope == app.current_vault_scope())
                    else {
                        return Vec::new();
                    };
                    let Some(rows) = p.result.as_ref() else {
                        return Vec::new();
                    };
                    range
                        .filter_map(|position| {
                            let i = *visible.get(position)?;
                            Some(app.render_cloud_result_row(p, rows.get(i)?, i, cx))
                        })
                        .collect()
                })
                .unwrap_or_default()
            },
        )
        .track_scroll(p.scroll.clone())
        .size_full();
        let table = div()
            .id("cloud-inventory-scroll")
            .flex_1()
            .min_h_0()
            .overflow_x_scroll()
            .rounded_lg()
            .border_1()
            .border_color(rgb(MacTheme::BORDER))
            .child(
                div()
                    .size_full()
                    .min_w(px(580.0))
                    .min_h_0()
                    .flex()
                    .flex_col()
                    .child(table_head())
                    .child(if has_results {
                        div().flex_1().min_h_0().child(list)
                    } else {
                        div().p_3().child(if rows.is_empty() {
                            "No hosts were returned for this source."
                        } else {
                            "No hosts match these filters."
                        })
                    }),
            );
        let footer = div()
            .id("cloud-import-footer")
            .flex()
            .flex_wrap()
            .flex_shrink_0()
            .items_end()
            .gap_3()
            .border_t_1()
            .border_color(rgb(MacTheme::BORDER))
            .pt_3()
            .child(
                div()
                    .w(px(255.0))
                    .max_w_full()
                    .child(TextField::new("Destination group", p.group.clone()).required(true)),
            )
            .child(
                div()
                    .flex_1()
                    .min_w(px(176.0))
                    .flex()
                    .flex_col()
                    .gap_1()
                    .child(
                        div()
                            .font_weight(FontWeight::SEMIBOLD)
                            .child(format!("{} discovered  ·  {selected} selected", rows.len())),
                    )
                    .child(subtle(format!(
                        "{ambiguous_ip} need an IP choice  ·  {no_ip} without IP"
                    ))),
            );
        let footer = if let Some((count, group)) = p.imported.as_ref() {
            footer
                .child(notice_card(
                    NoticeKind::Success,
                    None,
                    if *count > 0 {
                        format!("Imported {count} host profiles into {group}.")
                    } else {
                        "No new profiles; this selection is already imported.".into()
                    },
                ))
                .child(
                    button(
                        "cloud-open-group",
                        "Open group in Hosts",
                        ButtonVariant::Secondary,
                    )
                    .on_click(cx.listener(move |app, _, window, cx| {
                        let Some(group) = app
                            .cloud_mut()
                            .filter(|p| p.id == id)
                            .and_then(|p| p.imported.as_ref())
                            .map(|(_, group)| group.clone())
                        else {
                            return;
                        };
                        app.navigate_page("Hosts", Some(window), cx);
                        if app.page == Some("Hosts") {
                            app.browse_host_group(&group, cx);
                        }
                    })),
                )
        } else if selected > 0 && !p.busy {
            footer.child(
                button(
                    "cloud-import",
                    format!("Import {selected} host profiles"),
                    ButtonVariant::Primary,
                )
                .on_click(cx.listener(|app, _, _, cx| app.import_cloud_inventory(cx))),
            )
        } else {
            footer.child(AppButton::disabled(
                if p.busy {
                    "Importing…"
                } else {
                    "Import host profiles"
                },
                ButtonSize::Sm,
            ))
        };
        div()
            .flex()
            .flex_col()
            .flex_1()
            .min_h_0()
            .gap_3()
            .child(heading_row)
            .when(p.settings, |root| {
                root.child(
                    card()
                        .flex_shrink_0()
                        .child(subtle(
                            "Guest profiles inherit these identities from the destination group.",
                        ))
                        .child(
                            fields()
                                .child(self.cloud_identities(p, Profile::Ssh, cx))
                                .child(self.cloud_identities(p, Profile::Rdp, cx)),
                        ),
                )
            })
            .child(filters)
            .child(table)
            .child(footer)
    }

    fn render_cloud_result_row(
        &self,
        p: &CloudPanel,
        row: &Row,
        i: usize,
        cx: &mut Context<Self>,
    ) -> Div {
        let id = p.id;
        let ready = row.ready() && !p.busy && p.imported.is_none();
        let addresses = &row.addresses;
        let address = match addresses.as_slice() {
            [] => subtle("No IP reported"),
            [(ip, label)] => div()
                .flex()
                .flex_col()
                .child(div().text_sm().child(ip.to_string()))
                .child(
                    div()
                        .text_xs()
                        .text_color(rgb(MacTheme::TEXT_SECONDARY))
                        .child(*label),
                ),
            _ => self.cloud_picker(
                p,
                Picker::Address(i),
                row.address
                    .map_or_else(|| "Choose an IP".to_owned(), |ip| ip.to_string()),
                addresses
                    .iter()
                    .map(|(ip, label)| (Choice::Address(*ip), format!("{ip} · {label}")))
                    .collect(),
                250.0,
                cx,
            ),
        };
        let profile = if row.item.os == CloudGuestOs::Unknown && row.address.is_some() {
            self.cloud_picker(
                p,
                Picker::Profile(i),
                profile_label(row),
                [Profile::Ssh, Profile::Rdp]
                    .into_iter()
                    .map(|profile| (Choice::Profile(profile), profile.label().to_owned()))
                    .collect(),
                135.0,
                cx,
            )
        } else {
            subtle(row.profile.map_or("—", Profile::label))
        };
        table_line()
            .when(row.checked, |row| row.bg(rgb(MacTheme::SURFACE_ACTIVE)))
            .child(check_col().child(if ready {
                AppButton::control(
                    ("cloud-check", i),
                    ButtonVariant::Ghost,
                    ButtonSize::Sm,
                    row.checked,
                )
                .child(if row.checked { "✓" } else { "□" })
                .on_click(cx.listener(move |app, _, _, cx| {
                    if let Some(p) = app
                        .cloud_mut()
                        .filter(|p| p.id == id && !p.busy && p.imported.is_none())
                    {
                        if let Some(row) = p
                            .result
                            .as_mut()
                            .and_then(|rows| rows.get_mut(i))
                            .filter(|r| r.ready())
                        {
                            row.checked = !row.checked;
                        }
                        p.picker = None;
                        cx.notify();
                    }
                }))
                .into_any_element()
            } else {
                div()
                    .text_color(rgb(MacTheme::TEXT_SECONDARY))
                    .child(if row.checked { "✓" } else { "□" })
                    .into_any_element()
            }))
            .child(
                host_col()
                    .child(crate::ui::icon::render_icon(
                        os_icon(row.item.os).unwrap_or("server"),
                        false,
                        20.0,
                    ))
                    .child(
                        div()
                            .text_sm()
                            .font_weight(FontWeight::SEMIBOLD)
                            .min_w_0()
                            .truncate()
                            .child(row.item.name.clone()),
                    ),
            )
            .child(os_col().child(subtle(os_label(row.item.os))))
            .child(ip_col().child(address))
            .child(location_col().child(subtle(
                row.item.location.clone().unwrap_or_else(|| "—".into()),
            )))
            .child(profile_col().child(profile))
    }
}

#[cfg(feature = "monitoring-acceptance")]
pub(super) fn verify_cloud_card_geometry(
    handle: gpui::WindowHandle<Shellumi>,
    cx: &mut App,
    width: f32,
) {
    handle
        .update(cx, |app, window, cx| {
            app.open_infrastructure_tab(InfraModalTab::Providers, window, cx);
        })
        .unwrap();
    cx.update_window(handle.into(), |_, window, cx| window.draw(cx).clear())
        .unwrap();
    handle
        .update(cx, |app, _, _| {
            let modal = app.infra_modal.as_ref().unwrap();
            let [card, action, note] = modal
                .cloud_source_layout
                .each_ref()
                .map(gpui::ScrollHandle::bounds);
            assert!(
                action.size.height > px(12.0) && action.bottom() + px(10.0) <= card.bottom(),
                "Connect action must fit inside the card: {action:?} in {card:?}"
            );
            if width >= 1100.0 {
                assert!(
                    note.size.width <= px(955.0),
                    "Read-only note exceeded card grid: {note:?}"
                );
            }
        })
        .unwrap();
    for provider in [Provider::Aws, Provider::Azure, Provider::DigitalOcean] {
        handle
            .update(cx, |app, _, cx| app.choose_cloud(Some(provider), cx))
            .unwrap();
        cx.update_window(handle.into(), |_, window, cx| window.draw(cx).clear())
            .unwrap();
        handle
            .update(cx, |app, _, _| {
                let bounds = app.cloud_mut().unwrap().guide_heading_bounds.bounds();
                assert!(
                    bounds.size.width >= px(180.0) && bounds.size.height <= px(64.0),
                    "cloud guidance title collapsed: {bounds:?}"
                );
            })
            .unwrap();
    }
}

#[cfg(feature = "monitoring-acceptance")]
pub(super) fn exercise_cloud_preview(app: &mut Shellumi, cx: &mut Context<Shellumi>) {
    app.choose_cloud(Some(Provider::Azure), cx);
    let p = app
        .cloud_mut()
        .expect("Cloud Providers should open its own source panel");
    assert!(!p.azure_token);
    p.secret
        .update(cx, |input, cx| input.set_value("fixture-only", cx));
    app.pick_cloud_auth(true, cx);
    let p = app.cloud_mut().unwrap();
    assert!(p.azure_token);
    assert!(p.secret.read(cx).value().is_empty());
    assert!(p.result.is_none());
    let p = app.cloud_mut().unwrap();
    p.result = Some(vec![Row::new(CloudInstance {
        id: "fixture".into(),
        name: "fixture Windows".into(),
        os: CloudGuestOs::Windows,
        state: None,
        location: Some("East US".into()),
        instance_type: None,
        suggested_username: None,
        tags: Default::default(),
        public_ips: vec!["192.0.2.11".parse().unwrap()],
        private_ips: vec![],
        unclassified_ips: vec![],
    })]);
    assert_eq!(p.visible(cx), vec![0]);
    assert!(p.result.as_ref().unwrap()[0].ready());
    assert!(p.result.as_ref().unwrap()[0].import().is_none());
    app.choose_cloud(None, cx);
    assert!(app.infra_modal.as_ref().unwrap().cloud.is_none());
    tracing::info!("CLOUD_DISCOVERY_CONNECT_AND_REVIEW");
}

#[cfg(test)]
mod tests {
    use super::*;
    fn row(os: CloudGuestOs, private: &[&str], public: &[&str]) -> Row {
        Row::new(CloudInstance {
            id: "fixture".into(),
            name: "test-vm".into(),
            location: Some("West Europe".into()),
            state: None,
            instance_type: None,
            os,
            suggested_username: None,
            public_ips: public.iter().map(|s| s.parse().unwrap()).collect(),
            private_ips: private.iter().map(|s| s.parse().unwrap()).collect(),
            unclassified_ips: vec![],
            tags: Default::default(),
        })
    }

    #[test]
    fn cloud_review_requires_an_explicit_address_and_protocol_when_ambiguous() {
        let mut row = row(CloudGuestOs::Unknown, &["10.0.0.1"], &["192.0.2.10"]);
        assert!(row.matches("192.0.2.10", None, true));
        assert!(row.matches("west", Some(CloudGuestOs::Unknown), false));
        assert!(!row.matches("", Some(CloudGuestOs::Windows), false));
        assert!(!row.ready());
        row.checked = true;
        assert!(row.import().is_none());
        row.profile = Some(Profile::Rdp);
        row.address = Some("192.0.2.10".parse().unwrap());
        let plan = row.import().unwrap();
        assert_eq!(plan.stable_id, "cloud:fixture");
        assert!(plan.rdp);
        assert!(!plan.ssh);
    }

    #[test]
    fn cloud_review_preserves_missing_ips_and_only_imports_selected_hosts() {
        let missing = row(CloudGuestOs::Linux, &["127.0.0.1"], &[]);
        assert!(!missing.ready());
        assert!(!missing.matches("", None, true));
        let mut ready = row(CloudGuestOs::Windows, &["10.0.0.2"], &["10.0.0.2"]);
        assert!(ready.ready());
        assert!(ready.import().is_none());
        ready.checked = true;
        assert!(ready.import().unwrap().rdp);
    }
}
