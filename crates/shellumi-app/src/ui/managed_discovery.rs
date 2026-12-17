//! User-directed inventory and explicit vault import; management secrets never become guest credentials.

#[path = "managed_discovery_cdp_layers.rs"]
mod cdp_layers;
#[path = "managed_discovery_jumpserver.rs"]
mod jumpserver;

use super::managed_discovery_cdp::{CdpHostKeyReview, CdpRead};
use super::*;
use crate::ui::components::otp::Otp;
use crate::ui::components::{
    notice_card, AppButton, ButtonSize, ButtonVariant, NoticeKind, PasswordField, TextField,
};
use gpui::Div;
use shellumi_core::infrastructure::managed_discovery::{https_origin_key, ImportRow, VmCandidate};
use shellumi_core::infrastructure::proxmox_discovery::{
    AuthenticatorChallenge, CertificateVerification, Discovery as ProxmoxDiscovery, SignInMethod,
};
use shellumi_core::infrastructure::vmware_discovery::DiscoveryTarget;
use shellumi_core::{ConnectionProtocol, ProtocolCapabilities, SecretString, VaultScope};
use shellumi_ui::components::inventory_toolbar::{
    discovery_card_heading, discovery_connect_card, discovery_connect_columns,
    discovery_description, discovery_heading, discovery_source_grid, discovery_source_path,
    DISCOVERY_GUIDANCE_ICON_SIZE,
};
use shellumi_ui::components::segmented_control::{segment, segmented_group, SegmentSize};
use shellumi_ui::components::{
    button::AppTooltip,
    form::{combo_box, combo_box_option, combo_box_trigger, toggle_switch},
    notice::dismissible_inline_error,
};
use std::collections::BTreeSet;
use std::net::IpAddr;

const SERVER_DISCOVERY_IDENTITY_LIMIT: &str =
    "Discovery can create password identities only in a personal vault. Use the shared vault’s identity editor for team credentials.";

fn discovery_import_limitation(remote: bool) -> Option<&'static str> {
    if remote {
        Some("Import needs an unlocked personal vault. Discovery import is not supported in shared Server vaults.")
    } else {
        None
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Provider {
    Cdp,
    Esxi,
    Vcenter,
    Proxmox,
    JumpServer,
}

impl Provider {
    const ALL: [Self; 5] = [
        Self::Cdp,
        Self::Esxi,
        Self::Vcenter,
        Self::Proxmox,
        Self::JumpServer,
    ];

    fn card(self) -> (&'static str, &'static str, &'static str, &'static str) {
        match self {
            Self::JumpServer => (
                "provider_jumpserver",
                "JumpServer",
                "Import managed assets and credentials.",
                "Asset inventory",
            ),
            Self::Cdp => (
                "os_cisco_switch",
                "Cisco CDP",
                "Find neighboring Cisco switches.",
                "Network discovery",
            ),
            Self::Vcenter => (
                "provider_vmware_vcenter",
                "VMware vCenter",
                "Discover VMs across managed ESXi hosts.",
                "Virtual machines",
            ),
            Self::Esxi => (
                "os_vmware_esxi",
                "VMware ESXi",
                "Discover VMs on a standalone ESXi host.",
                "Virtual machines",
            ),
            Self::Proxmox => (
                "os_proxmox",
                "Proxmox VE",
                "Discover guests on a server or cluster.",
                "Virtual machines",
            ),
        }
    }

    fn key(self) -> &'static str {
        match self {
            Self::Cdp => "cdp",
            Self::Esxi => "esxi",
            Self::Vcenter => "vcenter",
            Self::Proxmox => "proxmox",
            Self::JumpServer => "jumpserver",
        }
    }
}

struct Row {
    item: VmCandidate,
    address: Entity<TextInput>,
    search_text: String,
    ssh: bool,
    rdp: bool,
}

impl Row {
    fn new(item: VmCandidate, address: Entity<TextInput>) -> Self {
        use std::fmt::Write as _;
        let mut search_text = item.name.to_lowercase();
        if let Some((_, host)) = &item.host {
            let _ = write!(search_text, "\n{}", host.to_lowercase());
        }
        if let Some(os) = item
            .os_icon
            .as_deref()
            .and_then(shellumi_core::host_logo::label)
        {
            let _ = write!(search_text, "\n{}", os.to_lowercase());
        } else {
            search_text.push_str("\nos unknown");
        }
        for address in &item.addresses {
            let _ = write!(search_text, "\n{address}");
        }
        Self {
            item,
            address,
            search_text,
            ssh: false,
            rdp: false,
        }
    }

    fn reported_os(&self) -> Option<&'static str> {
        self.item
            .os_icon
            .as_deref()
            .and_then(shellumi_core::host_logo::icon_name)
            .filter(|&icon| icon != "server")
    }

    fn offers_ssh(&self, provider: Provider) -> bool {
        provider == Provider::Cdp || !is_windows_guest(self.reported_os())
    }

    fn offers_rdp(&self, provider: Provider) -> bool {
        provider != Provider::Cdp
            && (self.reported_os().is_none() || is_windows_guest(self.reported_os()))
    }

    fn selected_protocols(&self, provider: Provider) -> (bool, bool) {
        (
            self.ssh && self.offers_ssh(provider),
            self.rdp && self.offers_rdp(provider),
        )
    }

    fn has_selection(&self, provider: Provider) -> bool {
        let (ssh, rdp) = self.selected_protocols(provider);
        ssh || rdp
    }

    fn has_usable_address(&self, cx: &App) -> bool {
        !self.item.addresses.is_empty() || reviewed_ip(self.address.read(cx).value()).is_some()
    }
}

fn is_windows_guest(os: Option<&str>) -> bool {
    matches!(os, Some("os_windows" | "os_windows_server"))
}

struct IdentityDraft {
    windows: bool,
    name: Entity<TextInput>,
    username: Entity<TextInput>,
    password: Entity<TextInput>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum IdentityChoice {
    Existing(i64),
    Create,
}

struct PendingSwitchKey {
    challenge: CdpHostKeyReview,
    neighbor: Option<usize>,
    legacy: bool,
}

enum ReadResult {
    Inventory(Vec<VmCandidate>),
    SwitchKey(CdpHostKeyReview),
    ProxmoxAuthenticator(AuthenticatorChallenge),
}

pub(crate) struct DiscoveryPanel {
    scope: VaultScope,
    id: uuid::Uuid,
    provider: Provider,
    source_selected: bool,
    source_focus: [FocusHandle; 5],
    jumpserver: Option<jumpserver::State>,
    proxmox_auth: SignInMethod,
    proxmox_otp: Otp,
    proxmox_challenge: Option<(AuthenticatorChallenge, CertificateVerification)>,
    proxmox_auth_focus: [FocusHandle; 2],
    endpoint: Entity<TextInput>,
    reviewed_source: Option<String>,
    pending_switch_key: Option<PendingSwitchKey>,
    filter: Entity<TextInput>,
    filter_value: String,
    address_picker: Option<(usize, Option<usize>)>,
    results_scroll: gpui::UniformListScrollHandle,
    results_scroll_grab: std::rc::Rc<std::cell::Cell<Option<f32>>>,
    only_addressed: bool,
    only_multiple_ips: bool,
    ip_jump: Option<usize>,
    import_settings_expanded: bool,
    address_trigger_bounds: gpui::ScrollHandle,
    address_menu_scroll: gpui::ScrollHandle,
    /// Exact reviewed form value, never saved or applied to another provider.
    unverified_management_endpoint: Option<(Provider, String)>,
    username: Entity<TextInput>,
    secret: Entity<TextInput>,
    group: Entity<TextInput>,
    ssh_identity: Option<i64>,
    rdp_identity: Option<i64>,
    identity_draft: Option<IdentityDraft>,
    identity_picker: Option<(bool, Option<usize>)>,
    identity_blur: Option<gpui::Subscription>,
    identity_search: Entity<TextInput>,
    identity_query: String,
    identity_trigger_focus: [FocusHandle; 2],
    identity_trigger_bounds: gpui::ScrollHandle,
    #[cfg(feature = "monitoring-acceptance")]
    create_identity_bounds: gpui::ScrollHandle,
    identity_menu_scroll: gpui::ScrollHandle,
    busy: bool,
    source_expanded: bool,
    issue: Option<String>,
    result: Option<String>,
    imported_group: Option<String>,
    #[cfg(feature = "monitoring-acceptance")]
    import_footer_bounds: gpui::ScrollHandle,
    #[cfg(feature = "monitoring-acceptance")]
    connect_heading_bounds: gpui::ScrollHandle,
    #[cfg(feature = "monitoring-acceptance")]
    connect_card_headings: [gpui::ScrollHandle; 2],
    #[cfg(feature = "monitoring-acceptance")]
    result_header_bounds: gpui::ScrollHandle,
    #[cfg(feature = "monitoring-acceptance")]
    identity_actions_bounds: gpui::ScrollHandle,
    #[cfg(feature = "monitoring-acceptance")]
    rendered_result_rows: std::cell::Cell<usize>,
    recursive: bool,
    cdp_layers: Option<cdp_layers::Run>,
    cdp_layer_summary: Option<String>,
    visited: BTreeSet<IpAddr>,
    rows: Vec<Row>,
}

const MAX_MANUAL_CDP_READS: usize = 16;
const MAX_PREVIEW_ROWS: usize = 1024;

fn input(cx: &mut Context<Shellumi>, placeholder: &'static str) -> Entity<TextInput> {
    cx.new(|cx| TextInput::new(cx, "", placeholder))
}

impl DiscoveryPanel {
    pub(super) fn motion_id(&self) -> gpui::ElementId {
        if !self.source_selected {
            return "discovery-sources".into();
        }
        let step = self.jumpserver.as_ref().map_or_else(
            || usize::from(!self.rows.is_empty()),
            jumpserver::State::step,
        );
        (self.provider.key(), step).into()
    }

    pub(super) fn new(scope: VaultScope, cx: &mut Context<Shellumi>) -> Self {
        let endpoint = input(cx, "192.0.2.10 or https://management.example");
        let filter = input(cx, "Filter name, address, or OS");
        let identity_search = input(cx, "Search vault identities");
        cx.observe(&identity_search, |app, field, cx| {
            if let Some(panel) = app
                .discovery_mut()
                .filter(|panel| panel.identity_search == field)
            {
                let query = field.read(cx).value().trim().to_lowercase();
                if query != panel.identity_query {
                    panel.identity_query = query;
                    if let Some((windows, _)) = panel.identity_picker {
                        panel.identity_picker = Some((windows, None));
                        panel
                            .identity_menu_scroll
                            .set_offset(gpui::point(px(0.0), px(0.0)));
                    }
                    cx.notify();
                }
            }
        })
        .detach();
        cx.observe(&filter, |app, field, cx| {
            if let Some(panel) = app.discovery_mut().filter(|panel| panel.filter == field) {
                let current = field.read(cx).value().trim().to_lowercase();
                if current != panel.filter_value {
                    panel.filter_value = current;
                    panel.reset_result_position();
                    if let Some(state) = panel.jumpserver.as_mut() {
                        state.reset_asset_scroll();
                    }
                    cx.notify();
                }
            }
        })
        .detach();
        cx.observe(&endpoint, |app, changed, cx| {
            if let Some(panel) = app
                .discovery_mut()
                .filter(|panel| panel.endpoint == changed)
            {
                if panel
                    .unverified_management_endpoint
                    .as_ref()
                    .is_some_and(|(_, reviewed)| reviewed != changed.read(cx).value())
                {
                    panel.unverified_management_endpoint = None;
                }
                if let Some(state) = &mut panel.jumpserver {
                    state.endpoint_changed(changed.read(cx).value());
                    cx.notify();
                }
                // Recalculate VMware certificate control validity as the endpoint is edited.
                if matches!(
                    panel.provider,
                    Provider::Esxi | Provider::Vcenter | Provider::Proxmox
                ) {
                    cx.notify();
                }
            }
        })
        .detach();
        Self {
            scope,
            id: uuid::Uuid::new_v4(),
            provider: Provider::Cdp,
            source_selected: false,
            source_focus: std::array::from_fn(|_| cx.focus_handle().tab_stop(true)),
            endpoint,
            jumpserver: None,
            proxmox_auth: SignInMethod::default(),
            proxmox_otp: Otp::new(cx),
            proxmox_challenge: None,
            proxmox_auth_focus: std::array::from_fn(|_| cx.focus_handle().tab_stop(true)),
            reviewed_source: None,
            pending_switch_key: None,
            filter,
            filter_value: String::new(),
            address_picker: None,
            results_scroll: gpui::UniformListScrollHandle::new(),
            results_scroll_grab: Default::default(),
            only_addressed: false,
            only_multiple_ips: false,
            ip_jump: None,
            import_settings_expanded: false,
            address_trigger_bounds: gpui::ScrollHandle::new(),
            address_menu_scroll: gpui::ScrollHandle::new(),
            unverified_management_endpoint: None,
            username: input(cx, "Management user or API token ID"),
            secret: cx
                .new(|cx| TextInput::new(cx, "", "Management password or token secret").masked()),
            group: input(cx, "Name for the imported host group"),
            ssh_identity: None,
            rdp_identity: None,
            identity_draft: None,
            identity_picker: None,
            identity_blur: None,
            identity_search,
            identity_query: String::new(),
            identity_trigger_focus: std::array::from_fn(|_| cx.focus_handle().tab_stop(true)),
            identity_trigger_bounds: gpui::ScrollHandle::new(),
            #[cfg(feature = "monitoring-acceptance")]
            create_identity_bounds: gpui::ScrollHandle::new(),
            identity_menu_scroll: gpui::ScrollHandle::new(),
            busy: false,
            source_expanded: true,
            issue: None,
            result: None,
            imported_group: None,
            #[cfg(feature = "monitoring-acceptance")]
            import_footer_bounds: gpui::ScrollHandle::new(),
            #[cfg(feature = "monitoring-acceptance")]
            connect_heading_bounds: gpui::ScrollHandle::new(),
            #[cfg(feature = "monitoring-acceptance")]
            connect_card_headings: std::array::from_fn(|_| gpui::ScrollHandle::new()),
            #[cfg(feature = "monitoring-acceptance")]
            result_header_bounds: gpui::ScrollHandle::new(),
            #[cfg(feature = "monitoring-acceptance")]
            identity_actions_bounds: gpui::ScrollHandle::new(),
            #[cfg(feature = "monitoring-acceptance")]
            rendered_result_rows: std::cell::Cell::new(0),
            recursive: false,
            cdp_layers: None,
            cdp_layer_summary: None,
            visited: BTreeSet::new(),
            rows: Vec::new(),
        }
    }

    fn choose_address_hint(&mut self, row: usize, item: usize, cx: &mut Context<Shellumi>) {
        self.result = None;
        if let Some((field, ip)) = self
            .rows
            .get(row)
            .and_then(|row| Some((&row.address, row.item.addresses.get(item)?)))
        {
            field.update(cx, |input, cx| input.set_value(&ip.to_string(), cx));
        }
        self.address_picker = None;
    }

    fn reset_result_position(&mut self) {
        self.address_picker = None;
        self.ip_jump = None;
        self.results_scroll = gpui::UniformListScrollHandle::new();
        self.results_scroll_grab.set(None);
    }

    fn visible_rows(&self, cx: &App) -> Vec<usize> {
        let query = self.filter.read(cx).value().trim().to_lowercase();
        self.rows
            .iter()
            .enumerate()
            .filter(|(_, row)| {
                (!self.only_addressed || row.has_usable_address(cx))
                    && (!self.only_multiple_ips || row.item.addresses.len() > 1)
                    && matches_discovery_filter(row, &query, cx)
            })
            .map(|(index, _)| index)
            .collect()
    }

    fn jump_to_multiple_ip_row(&mut self, forward: bool, cx: &App) {
        let candidates: Vec<_> = self
            .visible_rows(cx)
            .into_iter()
            .enumerate()
            .filter(|&(_, index)| self.rows[index].item.addresses.len() > 1)
            .collect();
        if candidates.is_empty() {
            return;
        }
        let current = self
            .ip_jump
            .and_then(|current| candidates.iter().position(|&(_, row)| row == current));
        let next = match (current, forward) {
            (Some(index), true) => (index + 1) % candidates.len(),
            (Some(index), false) => (index + candidates.len() - 1) % candidates.len(),
            (None, true) => 0,
            (None, false) => candidates.len() - 1,
        };
        let (position, row) = candidates[next];
        self.address_picker = None;
        self.ip_jump = Some(row);
        self.results_scroll
            .scroll_to_item(position, gpui::ScrollStrategy::Center);
    }

    fn reset_preview(&mut self, cx: &mut Context<Shellumi>) {
        self.unverified_management_endpoint = None;
        self.rows.clear();
        self.jumpserver = None;
        self.proxmox_auth = SignInMethod::default();
        self.proxmox_otp.clear(cx);
        self.proxmox_challenge = None;
        self.reset_result_position();
        self.only_addressed = false;
        self.only_multiple_ips = false;
        self.import_settings_expanded = false;
        self.reviewed_source = None;
        self.pending_switch_key = None;
        self.filter.update(cx, |input, cx| input.set_value("", cx));
        self.source_expanded = true;
        self.recursive = false;
        self.cdp_layers = None;
        self.cdp_layer_summary = None;
        self.identity_draft = None;
        self.identity_picker = None;
        self.identity_blur = None;
        self.ssh_identity = None;
        self.rdp_identity = None;
        self.endpoint
            .update(cx, |input, cx| input.set_value("", cx));
        self.username
            .update(cx, |input, cx| input.set_value("", cx));
        self.visited.clear();
        self.issue = None;
        self.result = None;
        self.imported_group = None;
        self.secret.update(cx, |input, cx| input.set_value("", cx));
    }
}

fn proxmox_verification(
    provider: Provider,
    raw_endpoint: &str,
    reviewed: Option<&(Provider, String)>,
) -> CertificateVerification {
    if provider == Provider::Proxmox
        && reviewed.is_some_and(|(p, endpoint)| *p == provider && endpoint == raw_endpoint)
        && https_origin_key(raw_endpoint.trim(), 8006).is_some()
    {
        CertificateVerification::SkipForAttempt
    } else {
        CertificateVerification::Required
    }
}

fn vmware_target(
    provider: Provider,
    endpoint: &str,
    reviewed_endpoint: Option<&(Provider, String)>,
) -> DiscoveryTarget {
    let approved = reviewed_endpoint.is_some_and(|(reviewed_provider, reviewed)| {
        *reviewed_provider == provider
            && reviewed == endpoint
            && https_origin_key(endpoint.trim(), 443).is_some()
    });
    match (provider, approved) {
        (Provider::Esxi, true) => DiscoveryTarget::EsxiWithoutCertificateVerification,
        (Provider::Vcenter, true) => DiscoveryTarget::VcenterWithoutCertificateVerification,
        (Provider::Vcenter, false) => DiscoveryTarget::Vcenter,
        _ => DiscoveryTarget::Esxi,
    }
}

pub(super) fn reviewed_ip(value: &str) -> Option<IpAddr> {
    let addr = value.trim().parse::<IpAddr>().ok()?.to_canonical();
    let usable = match addr {
        IpAddr::V4(a) => {
            !(a.is_unspecified()
                || a.is_loopback()
                || a.is_multicast()
                || a.is_broadcast()
                || a.is_link_local()
                || a.octets()[0] == 0
                || a.octets()[0] >= 240)
        }
        IpAddr::V6(a) => {
            !(a.is_unspecified()
                || a.is_loopback()
                || a.is_multicast()
                || a.is_unicast_link_local())
        }
    };
    usable.then_some(addr)
}

impl Shellumi {
    fn discovery_mut(&mut self) -> Option<&mut DiscoveryPanel> {
        let scope = self.current_vault_scope();
        self.infra_modal
            .as_mut()?
            .managed
            .as_mut()
            .filter(|panel| panel.scope == scope)
    }

    fn discovery_error(&mut self, error: impl Into<String>, cx: &mut Context<Self>) {
        if let Some(panel) = self.discovery_mut() {
            panel.issue = Some(error.into());
        }
        cx.notify();
    }

    pub(crate) fn open_discovery_panel(&mut self, cx: &mut Context<Self>) {
        let scope = self.current_vault_scope();
        if let Some(modal) = self.infra_modal.as_mut() {
            tracing::debug!("Opened managed Discovery panel");
            modal.active_tab = InfraModalTab::Managed;
            if modal
                .managed
                .as_ref()
                .is_none_or(|panel| panel.scope != scope)
            {
                modal.managed = Some(DiscoveryPanel::new(scope, cx));
            }
            cx.notify();
        }
    }

    fn collect_managed_inventory(&mut self, follow: Option<usize>, cx: &mut Context<Self>) {
        let Some(panel) = self.discovery_mut() else {
            return;
        };
        if panel.busy
            || panel.identity_draft.is_some()
            || panel.pending_switch_key.is_some()
            || panel.cdp_layers.is_some()
        {
            return;
        }
        if panel.provider == Provider::Cdp && panel.recursive && follow.is_none() {
            self.start_cdp_layers(cx);
            return;
        }
        if follow.is_none() {
            panel.cdp_layer_summary = None;
        }
        let provider = panel.provider;
        let typed_endpoint = panel.endpoint.read(cx).value();
        let vmware_target = vmware_target(
            provider,
            typed_endpoint,
            panel.unverified_management_endpoint.as_ref(),
        );
        let proxmox_tls = proxmox_verification(
            provider,
            typed_endpoint,
            panel.unverified_management_endpoint.as_ref(),
        );
        let proxmox_auth = panel.proxmox_auth;
        let resume_proxmox = provider == Provider::Proxmox && panel.proxmox_challenge.is_some();
        let otp = if resume_proxmox {
            let Some(code) = panel.proxmox_otp.code(cx) else {
                self.discovery_error("Enter the six-digit authenticator code.", cx);
                return;
            };
            Some(code)
        } else {
            None
        };
        let proxmox_challenge = panel
            .proxmox_challenge
            .take()
            .map(|(challenge, _)| challenge);
        let endpoint = typed_endpoint.trim().to_owned();
        let username = panel.username.read(cx).value().trim().to_owned();
        let id = panel.id;
        let scope = panel.scope.clone();
        let selected = panel.ssh_identity;
        let hop = if provider == Provider::Cdp {
            let value = match follow {
                Some(index) if !panel.recursive && panel.visited.len() < MAX_MANUAL_CDP_READS => {
                    let Some(row) = panel.rows.get(index) else {
                        return;
                    };
                    row.address.read(cx).value().to_owned()
                }
                Some(_) => return,
                None => endpoint.clone(),
            };
            let Some(address) = reviewed_ip(&value) else {
                self.discovery_error("Enter or select a usable switch IP address.", cx);
                return;
            };
            if follow.is_some() && panel.visited.contains(&address) {
                self.discovery_error("This switch was already visited in this preview.", cx);
                return;
            }
            Some(address)
        } else {
            if shellumi_core::infrastructure::managed_discovery::https_origin_key(
                &endpoint,
                if provider == Provider::Proxmox {
                    8006
                } else {
                    443
                },
            )
            .is_none()
                || username.is_empty()
                || (!resume_proxmox && panel.secret.read(cx).value().is_empty())
            {
                self.discovery_error(
                    "Enter the HTTPS management endpoint and its discovery credentials.",
                    cx,
                );
                return;
            }
            None
        };
        let secret = SecretString::new(panel.secret.read(cx).value().to_owned());
        let cdp_identity = if hop.is_some() {
            let Some(identity) = self
                .identities
                .iter()
                .find(|identity| Some(identity.id) == selected)
                .filter(|identity| !identity.is_imported_ssh_key())
                .map(SavedIdentity::to_identity)
            else {
                self.discovery_error(
                    "Select a saved, device-usable SSH identity for the switches.",
                    cx,
                );
                return;
            };
            if identity
                .password_secret_ref
                .as_deref()
                .is_some_and(|reference| {
                    reference != shellumi_storage::VAULT_IDENTITY_PASSWORD_MARKER
                })
            {
                self.discovery_error(
                    "Re-enter this identity’s password to save it in the vault before discovery.",
                    cx,
                );
                return;
            }
            let Ok(vault_id) = shellumi_core::VaultId::new(&scope.vault_id) else {
                return;
            };
            let store = shellumi_core::default_credential_store();
            let validator = shellumi_core::VaultCredentialStore::new(store.as_ref(), &vault_id);
            if [
                &identity.password_secret_ref,
                &identity.passphrase_secret_ref,
            ]
            .into_iter()
            .flatten()
            .any(|reference| {
                reference != shellumi_storage::VAULT_IDENTITY_PASSWORD_MARKER
                    && validator.validate_reference(reference).is_err()
            }) {
                self.discovery_error(
                    "The selected identity does not have vault-scoped credentials.",
                    cx,
                );
                return;
            }
            Some(identity)
        } else {
            None
        };
        let cdp_vault = cdp_identity
            .as_ref()
            .filter(|identity| {
                identity.password_secret_ref.as_deref()
                    == Some(shellumi_storage::VAULT_IDENTITY_PASSWORD_MARKER)
            })
            .map(|_| {
                (
                    self.active_vault_db_path(),
                    self.active_vault_key(),
                    scope.vault_id.clone(),
                )
            });
        let legacy = self.desktop.preferences.allow_legacy_ssh_algorithms;
        if let Some(panel) = self.discovery_mut() {
            panel.identity_picker = None;
            panel.busy = true;
            panel.address_picker = None;
            panel.unverified_management_endpoint = None;
            panel.issue = None;
            panel.result = None;
            panel.imported_group = None;
            panel.secret.update(cx, |input, cx| input.clear_secret(cx));
            panel.proxmox_otp.clear(cx);
            if follow.is_none() {
                panel.rows.clear();
                panel.reset_result_position();
                panel.visited.clear();
            }
        }
        cx.notify();
        let requested_source = endpoint.clone();
        let task = cx.background_executor().spawn(async move {
            let runtime = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .map_err(|_| "Could not start discovery.".to_owned())?;
            runtime.block_on(async move {
                use shellumi_core::infrastructure::{proxmox_discovery, vmware_discovery};
                let mut inventory = match (provider, hop, cdp_identity) {
                    (Provider::Cdp, Some(addr), Some(identity)) => {
                        let destination = shellumi_core::SshDestination::new(
                            &addr.to_string(),
                            &identity.username,
                            22,
                        )
                        .map_err(|e| e.to_string())?;
                        let vault_password = if let Some((database, key, vault)) = cdp_vault {
                            let database =
                                database.ok_or("The active vault could not be opened.")?;
                            let key = key.ok_or("Unlock the active vault to use this password.")?;
                            let mut store =
                                HostStore::open_existing_with_key(&database, Some(&key))
                                    .await
                                    .map_err(|error| error.to_string())?;
                            store.set_vault_id(
                                shellumi_core::VaultId::new(&vault)
                                    .map_err(|error| error.to_string())?,
                            );
                            Some(
                                store
                                    .resolve_active_identity_password(
                                        identity.id,
                                        &identity.username,
                                        Some(&key),
                                    )
                                    .await
                                    .map_err(|error| error.to_string())?,
                            )
                        } else {
                            None
                        };
                        let switches = match super::managed_discovery_cdp::collect(
                            destination,
                            identity,
                            vault_password,
                            legacy,
                        )
                        .await?
                        {
                            CdpRead::Inventory(switches) => switches,
                            CdpRead::Review(challenge) => {
                                return Ok(ReadResult::SwitchKey(challenge))
                            }
                        };
                        switches
                            .into_iter()
                            .map(|switch| {
                                let addresses = if switch.management_addresses.is_empty() {
                                    switch.entry_addresses
                                } else {
                                    let mut all = switch.management_addresses;
                                    for addr in switch.entry_addresses {
                                        if !all.contains(&addr) {
                                            all.push(addr);
                                        }
                                    }
                                    all
                                };
                                VmCandidate {
                                    stable_id: format!("cdp:{}", switch.device_id),
                                    name: switch.device_id,
                                    host: None,
                                    addresses,
                                    os_icon: switch.os_icon,
                                }
                            })
                            .collect()
                    }
                    (Provider::Esxi | Provider::Vcenter, _, _) => {
                        vmware_discovery::discover(
                            &endpoint,
                            &username,
                            secret.expose_secret(),
                            vmware_target,
                        )
                        .await?
                    }
                    (Provider::Proxmox, _, _) => {
                        if let (Some(challenge), Some(code)) = (proxmox_challenge, otp) {
                            challenge.verify(code.expose_secret()).await?
                        } else {
                            match proxmox_discovery::discover(
                                &endpoint,
                                &username,
                                secret.expose_secret(),
                                proxmox_auth,
                                proxmox_tls,
                            )
                            .await?
                            {
                                ProxmoxDiscovery::Inventory(items) => items,
                                ProxmoxDiscovery::Authenticator(challenge) => {
                                    return Ok(ReadResult::ProxmoxAuthenticator(challenge));
                                }
                            }
                        }
                    }
                    _ => return Err("Missing switch identity.".into()),
                };
                if provider != Provider::Cdp {
                    let source =
                        shellumi_core::infrastructure::managed_discovery::https_origin_key(
                            &endpoint,
                            if provider == Provider::Proxmox {
                                8006
                            } else {
                                443
                            },
                        )
                        .ok_or("Invalid HTTPS origin.")?;
                    for candidate in &mut inventory {
                        candidate.stable_id =
                            format!("{}:{source}/{}", provider.key(), candidate.stable_id);
                    }
                }
                Ok(ReadResult::Inventory(inventory))
            })
        });
        cx.spawn(async move |app, cx| {
            let result = task.await;
            let _ = app.update(cx, |app, cx| {
                let Some(panel) = app.discovery_mut().filter(|panel| panel.id == id) else {
                    return;
                };
                panel.busy = false;
                match result {
                    Ok(ReadResult::ProxmoxAuthenticator(challenge)) => {
                        panel.proxmox_challenge = Some((challenge, proxmox_tls));
                        panel.source_expanded = true;
                    }
                    Ok(ReadResult::SwitchKey(challenge)) => {
                        panel.pending_switch_key = Some(PendingSwitchKey { challenge, neighbor: follow, legacy });
                    }
                    Ok(ReadResult::Inventory(items)) => {
                        if let Some(address) = hop {
                            panel.visited.insert(address);
                        }
                        let mut seen = panel
                            .rows
                            .iter()
                            .map(|row| row.item.stable_id.clone())
                            .collect::<BTreeSet<_>>();
                        for mut item in items {
                            if panel.rows.len() == MAX_PREVIEW_ROWS {
                                panel.issue = Some("Preview limit reached. Import or start a new discovery before collecting more devices.".into());
                                break;
                            }
                            if !seen.insert(item.stable_id.clone()) {
                                continue;
                            }
                            item.addresses.retain(|address| {
                                Some(*address) != hop && reviewed_ip(&address.to_string()).is_some()
                            });
                            let initial = if item.addresses.len() == 1 {
                                item.addresses[0].to_string()
                            } else {
                                String::new()
                            };
                            let address = cx.new(|cx| {
                                TextInput::new(cx, &initial, "Choose or enter an IP address")
                            });
                            panel.rows.push(Row::new(item, address));
                        }
                        if follow.is_none() {
                            panel.reviewed_source = Some(requested_source);
                            panel.filter.update(cx, |input, cx| input.set_value("", cx));
                        }
                        panel.source_expanded = panel.rows.is_empty();
                        panel.import_settings_expanded = matches!(panel.provider, Provider::Esxi | Provider::Vcenter | Provider::Proxmox)
                            && !panel.rows.is_empty();
                        panel.result = panel.rows.is_empty().then(|| "No import candidates were returned. Check the source or try a different endpoint.".into());
                        tracing::debug!(
                            count = panel.rows.len(),
                            "Prepared managed discovery preview"
                        );
                    }
                    Err(error) => {
                        tracing::warn!(
                            provider = provider.key(),
                            "Managed discovery did not complete"
                        );
                        panel.issue = Some(error);
                    }
                }
                cx.notify();
            });
        })
        .detach();
    }

    fn approve_cdp_key(&mut self, cx: &mut Context<Self>) {
        let legacy = self.desktop.preferences.allow_legacy_ssh_algorithms;
        let Some(panel) = self
            .discovery_mut()
            .filter(|panel| !panel.busy && panel.provider == Provider::Cdp)
        else {
            return;
        };
        let Some(pending) = panel.pending_switch_key.take() else {
            return;
        };
        let current_address = match pending.neighbor {
            Some(index) if !panel.recursive => panel
                .rows
                .get(index)
                .and_then(|row| reviewed_ip(row.address.read(cx).value())),
            Some(_) => None,
            None => reviewed_ip(panel.endpoint.read(cx).value()),
        };
        if pending.legacy != legacy || current_address != Some(pending.challenge.address()) {
            panel.issue =
                Some("The selected switch or SSH settings changed. Start a new key review.".into());
            cx.notify();
            return;
        }
        let id = panel.id;
        let neighbor = pending.neighbor.is_some();
        panel.busy = true;
        panel.issue = None;
        cx.notify();
        let task = cx.background_executor().spawn(async move {
            super::managed_discovery_cdp::trust_host_key(pending.challenge, legacy)
        });
        cx.spawn(async move |app, cx| {
            let result = task.await;
            let _ = app.update(cx, |app, cx| {
                let Some(panel) = app.discovery_mut().filter(|panel| panel.id == id) else {
                    return;
                };
                panel.busy = false;
                match result {
                    Ok(()) => {
                        panel.result = Some(
                            if neighbor {
                                "Host key saved. Select Read neighbor again to collect CDP."
                            } else {
                                "Host key saved. Select Discover neighbors again."
                            }
                            .into(),
                        );
                    }
                    Err(error) => panel.issue = Some(error),
                }
                cx.notify();
            });
        })
        .detach();
    }

    fn cdp_key_review(&self, panel: &DiscoveryPanel, cx: &mut Context<Self>) -> Option<Div> {
        let pending = panel.pending_switch_key.as_ref()?;
        Some(div().flex().flex_col().gap_2().child(notice_card(
            NoticeKind::Warning,
            None,
            format!("Unknown SSH host key for {}. Verify this fingerprint with a trusted source before saving it: {}", pending.challenge.address(), pending.challenge.fingerprint()),
        )).child(
            div().flex().flex_wrap().gap_2()
                .child(AppButton::sized("discovery-trust-cdp-key", "Save verified key", ButtonVariant::Primary, ButtonSize::Sm)
                    .on_click(cx.listener(|app, _, _, cx| app.approve_cdp_key(cx))))
                .child(AppButton::sized("discovery-cancel-cdp-key", "Cancel", ButtonVariant::Secondary, ButtonSize::Sm)
                    .on_click(cx.listener(|app, _, _, cx| {
                        if let Some(panel) = app.discovery_mut() {
                            panel.pending_switch_key = None;
                            cx.notify();
                        }
                    })))
        ))
    }

    fn managed_discovery_import_limitation(&self) -> Option<&'static str> {
        discovery_import_limitation(self.is_active_vault_remote())
    }

    fn dismiss_discovery_error(&mut self, cx: &mut Context<Self>) {
        if let Some(panel) = self.discovery_mut() {
            panel.issue = None;
            cx.notify();
        }
    }

    fn discovery_error_label(&self, error: String, cx: &mut Context<Self>) -> Div {
        dismissible_inline_error(
            error,
            cx.listener(|app, _, _, cx| app.dismiss_discovery_error(cx)),
        )
    }

    fn import_managed_preview(&mut self, cx: &mut Context<Self>) {
        let Some(panel) = self.discovery_mut() else {
            return;
        };
        if panel.busy
            || panel.identity_draft.is_some()
            || panel.pending_switch_key.is_some()
            || panel.cdp_layers.is_some()
        {
            return;
        }
        let group = panel.group.read(cx).value().trim().to_owned();
        let ssh_identity = panel.ssh_identity;
        let rdp_identity = panel.rdp_identity;
        let id = panel.id;
        let scope = panel.scope.clone();
        let rows: Option<Vec<_>> = panel
            .rows
            .iter()
            .filter(|row| {
                row.has_selection(panel.provider)
                    && (!panel.only_addressed || row.has_usable_address(cx))
            })
            .map(|row| {
                let (ssh, rdp) = row.selected_protocols(panel.provider);
                Some(ImportRow {
                    stable_id: row.item.stable_id.clone(),
                    name: row.item.name.clone(),
                    host: row.item.host.clone(),
                    address: reviewed_ip(row.address.read(cx).value())?,
                    ssh,
                    rdp,
                    os_icon: row.item.os_icon.clone(),
                })
            })
            .collect();
        let Some(rows) = rows else {
            self.discovery_error("Each selected profile needs a usable IP address.", cx);
            return;
        };
        if group.is_empty() || rows.is_empty() {
            self.discovery_error("Name the group and select at least one profile.", cx);
            return;
        }
        if let Some(limitation) = self.managed_discovery_import_limitation() {
            self.discovery_error(limitation, cx);
            return;
        }
        let (Some(path), Some(key)) = (
            self.active_vault_db_path(),
            self.active_vault_keys.get(&scope.vault_id).cloned(),
        ) else {
            self.discovery_error("Unlock the active vault before importing profiles.", cx);
            return;
        };
        if let Some(panel) = self.discovery_mut() {
            panel.busy = true;
            panel.issue = None;
            panel.result = None;
            panel.imported_group = None;
        }
        cx.notify();
        let imported_group = group.clone();
        let task = cx.background_executor().spawn(async move {
            let runtime = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .map_err(|_| "Could not start the inventory import.".to_owned())?;
            runtime.block_on(async {
                let mut store = HostStore::open_with_key(&path, Some(&key))
                    .await
                    .map_err(|_| "Could not open the vault.")?;
                store.set_vault_id(
                    shellumi_core::VaultId::new(&scope.vault_id).map_err(|_| "Invalid vault.")?,
                );
                store
                    .import_managed_discovery(&group, ssh_identity, rdp_identity, &rows)
                    .await
                    .map_err(|error| error.to_string())
            })
        });
        cx.spawn(async move |app, cx| {
            let result = task.await;
            let _ = app.update(cx, |app, cx| {
                let Some(panel) = app.discovery_mut().filter(|panel| panel.id == id) else {
                    return;
                };
                panel.busy = false;
                match result {
                    Ok(count) => {
                        panel.result = Some(if count == 0 {
                            format!("No new profiles. The reviewed profiles are already in “{imported_group}”.")
                        } else {
                            format!("Imported {count} host profiles into “{imported_group}”.")
                        });
                        panel.imported_group = Some(imported_group);
                        app.load_hosts(cx);
                        let refreshed_scope = app.current_vault_scope();
                        // Our own host refresh advances the generation. Only transfer
                        // this already-committed preview to the new generation.
                        if let Some(panel) = app.infra_modal.as_mut()
                            .and_then(|modal| modal.managed.as_mut())
                            .filter(|panel| panel.id == id)
                        {
                            panel.scope = refreshed_scope;
                        }
                        app.desktop_command(shellumi_storage::desktop::Command::Refresh, cx);
                        tracing::info!(count, "Imported managed host profiles");
                    }
                    Err(error) => {
                        panel.issue = Some(error);
                        tracing::warn!("Managed host import was not committed");
                    }
                }
                cx.notify();
            });
        })
        .detach();
    }

    fn set_bulk_discovery_selection(&mut self, select: bool, cx: &mut Context<Self>) {
        let Some(panel) = self.discovery_mut().filter(|panel| {
            !panel.busy && panel.identity_draft.is_none() && panel.pending_switch_key.is_none()
        }) else {
            return;
        };
        panel.result = None;
        panel.issue = None;
        if select {
            let mut skipped = 0;
            let mut added = 0;
            for index in panel.visible_rows(cx) {
                let row = &mut panel.rows[index];
                if row.has_selection(panel.provider) {
                    continue; // Preserve explicitly chosen connection types.
                }
                if reviewed_ip(row.address.read(cx).value()).is_none() {
                    skipped += 1;
                    continue; // Do not guess between NICs or select a missing IP.
                }
                row.ssh = row.offers_ssh(panel.provider);
                row.rdp = !row.ssh;
                added += 1;
            }
            if skipped != 0 {
                let selected: usize = panel
                    .rows
                    .iter()
                    .filter(|row| {
                        (!panel.only_addressed || row.has_usable_address(cx))
                            && row.has_selection(panel.provider)
                    })
                    .count();
                panel.result = Some(format!(
                    "{selected} hosts selected · {skipped} shown rows still need an IP address."
                ));
            }
            tracing::debug!(added, skipped, "Selected addressed discovery results");
        } else {
            for row in &mut panel.rows {
                row.ssh = false;
                row.rdp = false;
            }
            tracing::debug!("Cleared discovery profile selection");
        }
        cx.notify();
    }

    fn open_imported_discovery_group(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        let Some(group) = self
            .discovery_mut()
            .and_then(|panel| panel.imported_group.clone())
        else {
            return;
        };
        self.navigate_page("Hosts", Some(window), cx);
        if self.infra_modal.is_none() {
            self.search_input
                .update(cx, |input, cx| input.set_value("", cx));
            self.quick_connect_input
                .update(cx, |input, cx| input.set_value("", cx));
            self.active_tag_filter = None;
            self.browse_host_group(&group, cx);
        }
    }

    fn save_discovery_identity(&mut self, cx: &mut Context<Self>) {
        let Some(panel) = self.discovery_mut() else {
            return;
        };
        let Some(draft) = panel.identity_draft.as_ref().filter(|_| !panel.busy) else {
            return;
        };
        let id = panel.id;
        let scope = panel.scope.clone();
        let windows = draft.windows;
        let name = draft.name.read(cx).value().trim().to_owned();
        let user = draft.username.read(cx).value().trim().to_owned();
        let password = SecretString::new(draft.password.read(cx).value().to_owned());
        if name.is_empty()
            || user.is_empty()
            || user.chars().any(|c| c.is_whitespace() || c.is_control())
            || password.expose_secret().is_empty()
            || !shellumi_core::connection::is_askpass_secret_supported(password.expose_secret())
        {
            self.discovery_error(
                "Enter an identity name, a username without spaces, and a single-line password.",
                cx,
            );
            return;
        }
        if self.is_active_vault_remote() {
            self.discovery_error(SERVER_DISCOVERY_IDENTITY_LIMIT, cx);
            return;
        }
        let (Some(path), Some(key)) = (
            self.active_vault_db_path(),
            self.active_vault_keys.get(&scope.vault_id).cloned(),
        ) else {
            self.discovery_error("Unlock the active vault before creating an identity.", cx);
            return;
        };
        if let Some(panel) = self.discovery_mut() {
            panel.busy = true;
            panel.issue = None;
            if let Some(draft) = &panel.identity_draft {
                draft
                    .password
                    .update(cx, |input, cx| input.set_value("", cx));
            }
        }
        cx.notify();
        let task = cx.background_executor().spawn(async move {
            let runtime = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .map_err(|_| "Could not start identity creation.".to_owned())?;
            runtime.block_on(create_discovery_identity(
                &path, &scope, &key, name, user, password,
            ))
        });
        cx.spawn(async move |app, cx| {
            let result = task.await;
            let _ = app.update(cx, |app, cx| {
                let Some(panel) = app.discovery_mut().filter(|panel| panel.id == id) else {
                    return;
                };
                panel.busy = false;
                match result {
                    Ok(identity) => {
                        if windows {
                            panel.rdp_identity = Some(identity);
                        } else {
                            panel.ssh_identity = Some(identity);
                        }
                        panel.identity_draft = None;
                        panel.result = Some("Identity created and selected.".into());
                        app.load_identities(cx);
                        tracing::info!("Created a discovery group identity");
                    }
                    Err(error) => {
                        panel.issue = Some(error);
                        tracing::warn!("Could not create discovery group identity");
                    }
                }
                cx.notify();
            });
        })
        .detach();
    }

    fn select_discovery_provider(&mut self, provider: Provider, cx: &mut Context<Self>) {
        if let Some(panel) = self.discovery_mut().filter(|panel| {
            !panel.busy
                && panel.pending_switch_key.is_none()
                && (!panel.source_selected || panel.provider != provider)
        }) {
            panel.provider = provider;
            panel.source_selected = true;
            panel.reset_preview(cx);
            if provider == Provider::JumpServer {
                panel.jumpserver = Some(jumpserver::State::new(cx));
            }
            tracing::debug!(provider = provider.key(), "Selected Discovery source type");
            cx.notify();
        }
    }

    fn toggle_discovery_identity_picker(
        &mut self,
        id: uuid::Uuid,
        windows: bool,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        let Some(panel) = self.discovery_mut().filter(|panel| {
            panel.id == id
                && !panel.busy
                && panel.identity_draft.is_none()
                && panel.pending_switch_key.is_none()
        }) else {
            return;
        };
        if panel
            .identity_picker
            .is_some_and(|(which, _)| which == windows)
        {
            panel.identity_picker = None;
            panel.identity_trigger_focus[usize::from(windows)].focus(window);
        } else {
            panel.identity_query.clear();
            panel
                .identity_search
                .update(cx, |field, cx| field.set_value("", cx));
            panel.identity_menu_scroll = gpui::ScrollHandle::new();
            panel.identity_picker = Some((windows, None));
            let focus = panel.identity_search.focus_handle(cx);
            let watched = focus.clone();
            panel.identity_blur = Some(cx.on_blur(&focus, window, move |app, window, cx| {
                if !watched.is_focused(window) {
                    if let Some(panel) = app.discovery_mut().filter(|panel| panel.id == id) {
                        panel.identity_picker = None;
                        cx.notify();
                    }
                }
            }));
            focus.focus(window);
        }
        cx.notify();
    }

    fn apply_discovery_identity_choice(
        &mut self,
        panel_id: uuid::Uuid,
        windows: bool,
        choice: IdentityChoice,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        let Some(panel) = self.discovery_mut().filter(|panel| {
            panel.id == panel_id
                && !panel.busy
                && panel.identity_draft.is_none()
                && panel
                    .identity_picker
                    .is_some_and(|(open, _)| open == windows)
        }) else {
            return;
        };
        panel.identity_picker = None;
        match choice {
            IdentityChoice::Existing(id) => {
                if windows {
                    panel.rdp_identity = Some(id);
                } else {
                    panel.ssh_identity = Some(id);
                }
                panel.identity_trigger_focus[usize::from(windows)].focus(window);
            }
            IdentityChoice::Create => {
                tracing::debug!(windows, "Opened inline discovery identity editor");
                panel.issue = None;
                let name = input(cx, "Identity name");
                name.focus_handle(cx).focus(window);
                panel.identity_draft = Some(IdentityDraft {
                    windows,
                    name,
                    username: input(cx, "Login user"),
                    password: cx.new(|cx| TextInput::new(cx, "", "Login password").masked()),
                });
            }
        }
        cx.notify();
    }

    fn discovery_identity_choices(
        &self,
        panel: &DiscoveryPanel,
        windows: bool,
        cx: &mut Context<Self>,
    ) -> Div {
        let title = if panel.provider == Provider::Cdp {
            "SSH identity"
        } else if windows {
            "VM RDP identity"
        } else {
            "VM SSH identity"
        };
        let protocol = if windows {
            ConnectionProtocol::Rdp
        } else {
            ConnectionProtocol::Ssh
        };
        let selected = if windows {
            panel.rdp_identity
        } else {
            panel.ssh_identity
        };
        let compatible = |identity: &&SavedIdentity| {
            ProtocolCapabilities::for_protocol(protocol)
                .is_auth_method_compatible(&identity.auth_method)
                && (panel.provider != Provider::Cdp || !identity.is_imported_ssh_key())
        };
        let highlight = panel
            .identity_picker
            .filter(|(open, _)| *open == windows)
            .map(|(_, highlight)| highlight);
        let readonly =
            panel.busy || panel.identity_draft.is_some() || panel.pending_switch_key.is_some();
        let expanded = highlight.is_some() && !readonly;
        let label = self
            .identities
            .iter()
            .filter(compatible)
            .find(|identity| selected == Some(identity.id))
            .map_or("Select a vault identity", |identity| identity.name.as_str());
        let id = panel.id;
        let trigger = combo_box_trigger(
            ("discovery-identity-trigger", usize::from(windows)),
            label.to_owned(),
            expanded,
        );
        let trigger = if readonly {
            trigger.opacity(0.65)
        } else {
            trigger
                .track_focus(&panel.identity_trigger_focus[usize::from(windows)])
                .when(expanded, |trigger| {
                    trigger.track_scroll(&panel.identity_trigger_bounds)
                })
                .on_click(cx.listener(move |app, _, window, cx| {
                    app.toggle_discovery_identity_picker(id, windows, window, cx);
                }))
                .on_key_down(
                    cx.listener(move |app, event: &gpui::KeyDownEvent, window, cx| {
                        if event.keystroke.key == "down" && !event.keystroke.modifiers.modified() {
                            app.toggle_discovery_identity_picker(id, windows, window, cx);
                            cx.stop_propagation();
                        }
                    }),
                )
        };
        let menu = expanded.then(|| {
            // Read the current field during render. The observer resets the
            // highlight, but its notification may not have flushed yet.
            let query = panel.identity_search.read(cx).value().trim().to_lowercase();
            let mut options = self.identities.iter().filter(compatible)
                .filter(|identity| identity.name.to_lowercase().contains(&query))
                .map(|identity| (IdentityChoice::Existing(identity.id), identity.name.clone()))
                .collect::<Vec<_>>();
            options.sort_by_cached_key(|(_, name)| name.to_lowercase());
            let no_matches = options.is_empty();
            let create_index = options.len();
            let keyboard_options = options.iter().map(|(choice, _)| *choice).chain([IdentityChoice::Create]).collect::<Vec<_>>();
            let anchor = panel.identity_trigger_bounds.clone();
            let menu = div()
                .id(("discovery-identity-menu", usize::from(windows)))
                .on_mouse_down_out(cx.listener(move |app, event: &gpui::MouseDownEvent, _, cx| {
                    if !anchor.bounds().contains(&event.position) {
                        if let Some(panel) = app.discovery_mut().filter(|panel| panel.id == id) {
                            panel.identity_picker = None;
                            cx.notify();
                        }
                    }
                }))
                .on_key_down(cx.listener(move |app, event: &gpui::KeyDownEvent, window, cx| {
                    if event.keystroke.modifiers.modified() { return; }
                    let Some(panel) = app.discovery_mut().filter(|panel| panel.id == id && !panel.busy) else { return; };
                    let Some((which, current)) = panel.identity_picker else { return; };
                    if which != windows { return; }
                    let key = event.keystroke.key.as_str();
                    if matches!(key, "down" | "up" | "enter")
                        && panel.identity_search.read(cx).value().trim().to_lowercase() != query
                    {
                        // Never act on results from a previous search frame.
                        panel.identity_picker = Some((windows, None));
                        cx.notify();
                        cx.stop_propagation();
                        return;
                    }
                    let count = keyboard_options.len();
                    match event.keystroke.key.as_str() {
                        "down" | "up" => {
                            let step = if event.keystroke.key == "down" {
                                current.map_or(0, |index| (index + 1).min(count - 1))
                            } else {
                                current.map_or(count - 1, |index| index.saturating_sub(1))
                            };
                            panel.identity_picker = Some((windows, Some(step)));
                            if step < create_index {
                                panel.identity_menu_scroll.scroll_to_item(step);
                            }
                        }
                        "enter" => {
                            let index = current.unwrap_or(0);
                            if let Some(choice) = keyboard_options.get(index).copied() {
                                app.apply_discovery_identity_choice(id, windows, choice, window, cx);
                            }
                        }
                        "escape" => {
                            panel.identity_picker = None;
                            panel.identity_trigger_focus[usize::from(windows)].focus(window);
                        }
                        "tab" => {
                            panel.identity_picker = None;
                            cx.notify();
                            return;
                        }
                        _ => return,
                    }
                    cx.stop_propagation();
                    cx.notify();
                }))
                .child(panel.identity_search.clone());
            let mut list = div()
                .id(("discovery-identity-options", usize::from(windows)))
                .track_scroll(&panel.identity_menu_scroll)
                .flex().flex_col().gap_0p5().min_h_0().max_h(px(160.0)).overflow_y_scroll();
            if no_matches {
                list = list.child(div().px_2().py_1().text_xs()
                    .text_color(rgb(MacTheme::TEXT_SECONDARY)).child("No matching identities"));
            }
            for (index, (choice, name)) in options.into_iter().enumerate() {
                let active = highlight.flatten().map_or(
                    matches!(choice, IdentityChoice::Existing(identity) if Some(identity) == selected),
                    |cursor| cursor == index,
                );
                list = list.child(combo_box_option(("discovery-identity-option", index), name, active)
                    .on_click(cx.listener(move |app, _, window, cx| {
                        app.apply_discovery_identity_choice(id, windows, choice, window, cx);
                    })));
            }
            // Keep the action reachable even when the vault fills the results viewport.
            let create = combo_box_option(("discovery-identity-create", usize::from(windows)),
                "Create identity…", highlight.flatten() == Some(create_index))
                .on_click(cx.listener(move |app, _, window, cx| {
                    app.apply_discovery_identity_choice(id, windows, IdentityChoice::Create, window, cx);
                }));
            #[cfg(feature = "monitoring-acceptance")]
            let create = create.track_scroll(&panel.create_identity_bounds);
            menu.child(list).child(create)
        });
        div()
            .flex()
            .flex_col()
            .min_w_0()
            .gap_1()
            .child(div().text_sm().child(title))
            .child(combo_box(trigger, menu, 300.0))
    }

    pub(super) fn render_managed_discovery(
        &self,
        panel: &DiscoveryPanel,
        cx: &mut Context<Self>,
    ) -> Div {
        if panel.scope != self.current_vault_scope() {
            return div().child(notice_card(
                NoticeKind::Warning,
                None,
                "The active vault changed. Reopen Discovery to start again.",
            ));
        }
        if let Some(run) = &panel.cdp_layers {
            return self.render_cdp_layer(panel, run, cx);
        }
        let enabled =
            !panel.busy && panel.pending_switch_key.is_none() && panel.identity_draft.is_none();
        if !panel.source_selected {
            return div().flex_1().flex().min_h_0().child(div()
                .id("discovery-source-picker")
                .flex()
                .flex_col()
                .flex_1()
                .min_h_0()
                .overflow_y_scroll()
                .gap_4()
                .child(discovery_heading(
                    "Choose a discovery source",
                    "Find assets from your own infrastructure and review them before importing.",
                ))
                .child(
                    discovery_source_grid().children(
                        [
                            Provider::JumpServer,
                            Provider::Cdp,
                            Provider::Vcenter,
                            Provider::Esxi,
                            Provider::Proxmox,
                        ]
                        .into_iter()
                        .map(|provider| {
                            let index = Provider::ALL
                                .iter()
                                .position(|item| *item == provider)
                                .unwrap_or(0);
                            let focus = &panel.source_focus[index];
                            let (icon, label, detail, kind) = provider.card();
                            shellumi_ui::components::inventory_toolbar::inventory_source_card(
                                ("discovery-source-card", index),
                                focus,
                                crate::ui::icon::render_icon(icon, false, 36.0),
                                label,
                                detail,
                                kind,
                                None,
                            )
                            .on_click(cx.listener(move |app, _, _, cx| {
                                app.select_discovery_provider(provider, cx)
                            }))
                            .on_key_down(cx.listener(
                                move |app, event: &gpui::KeyDownEvent, _, cx| {
                                    if matches!(event.keystroke.key.as_str(), "enter" | "space")
                                        && !event.keystroke.modifiers.modified()
                                    {
                                        app.select_discovery_provider(provider, cx);
                                        cx.stop_propagation();
                                    }
                                },
                            ))
                        }),
                    ),
                ));
        }
        let source_picker = discovery_source_path(
            "Self-Hosted",
            panel.provider.card().1,
            enabled.then(|| {
                AppButton::sized(
                    "discovery-change-source",
                    "Change source",
                    ButtonVariant::Secondary,
                    ButtonSize::Sm,
                )
                .on_click(cx.listener(|app, _, window, cx| {
                    if let Some(panel) = app.discovery_mut().filter(|panel| {
                        !panel.busy
                            && panel.pending_switch_key.is_none()
                            && panel.identity_draft.is_none()
                    }) {
                        panel.reset_preview(cx);
                        panel.source_selected = false;
                        panel.source_focus[4].focus(window);
                        cx.notify();
                    }
                }))
                .into_any_element()
            }),
        );
        if let Some(state) = panel.jumpserver.as_ref() {
            return div()
                .w_full()
                .min_w_0()
                .flex_1()
                .flex()
                .flex_col()
                .min_h_0()
                .gap_3()
                .child(source_picker)
                .child(self.render_jumpserver(panel, state, cx));
        }
        let cdp = panel.provider == Provider::Cdp;
        let has_preview = !panel.rows.is_empty();
        let mut body = div()
            .id("managed-discovery-content")
            .flex()
            .w_full()
            .min_w_0()
            .min_h_0()
            .flex_col()
            .gap_3()
            .child(source_picker)
            .child(
                shellumi_ui::components::inventory_toolbar::inventory_progress_steps(
                    &["Connect", "Review & import"],
                    usize::from(has_preview),
                ),
            )
            .when(!has_preview || panel.identity_draft.is_some(), |body| {
                body.flex_1().overflow_y_scroll()
            })
            .when(has_preview && panel.identity_draft.is_none(), |body| {
                body.flex_shrink_0()
            })
            .when(!has_preview, |body| {
                body.child(managed_discovery_title(panel, false))
            })
            .when(has_preview, |body| {
                body.child(
                    div()
                        .flex()
                        .w_full()
                        .flex_shrink_0()
                        .items_center()
                        .justify_between()
                        .flex_wrap()
                        .gap_2()
                        .child(
                            managed_discovery_title(panel, true)
                                .w(px(360.0))
                                .min_w(px(220.0))
                                .max_w_full()
                                .flex_1(),
                        )
                        .when(!panel.busy, |header| {
                            header.child(
                                AppButton::sized(
                                    "discovery-toggle-source",
                                    if panel.source_expanded {
                                        "Hide settings"
                                    } else if cdp {
                                        "Seed switch & SSH settings"
                                    } else {
                                        "Connection settings"
                                    },
                                    ButtonVariant::Secondary,
                                    ButtonSize::Sm,
                                )
                                .on_click(cx.listener(
                                    |app, _, _, cx| {
                                        if let Some(panel) =
                                            app.discovery_mut().filter(|panel| !panel.busy)
                                        {
                                            panel.identity_picker = None;
                                            panel.source_expanded = !panel.source_expanded;
                                            if panel.source_expanded {
                                                panel.import_settings_expanded = false;
                                            }
                                            cx.notify();
                                        }
                                    },
                                )),
                            )
                        })
                        .when(
                            !cdp && panel.identity_draft.is_none() && !panel.busy,
                            |header| {
                                header.child(
                                    AppButton::control(
                                        "discovery-toggle-import-settings",
                                        ButtonVariant::Secondary,
                                        ButtonSize::Sm,
                                        panel.import_settings_expanded,
                                    )
                                    .child(if panel.import_settings_expanded {
                                        "Hide import settings"
                                    } else {
                                        "Import settings"
                                    })
                                    .on_click(cx.listener(
                                        |app, _, _, cx| {
                                            if let Some(panel) =
                                                app.discovery_mut().filter(|panel| !panel.busy)
                                            {
                                                panel.identity_picker = None;
                                                panel.import_settings_expanded =
                                                    !panel.import_settings_expanded;
                                                if panel.import_settings_expanded {
                                                    panel.source_expanded = false;
                                                }
                                                cx.notify();
                                            }
                                        },
                                    )),
                                )
                            },
                        ),
                )
            });

        let source_heading = discovery_card_heading(
            crate::ui::icon::render_icon(panel.provider.card().0, false, 32.0),
            if cdp {
                "Seed switch & SSH settings"
            } else {
                "Management connection"
            },
        );
        #[cfg(feature = "monitoring-acceptance")]
        let source_heading = source_heading.track_scroll(&panel.connect_card_headings[0]);
        let mut source = discovery_connect_card().child(source_heading);
        if cdp {
            source = source
                .child(
                    div()
                        .flex()
                        .flex_wrap()
                        .items_end()
                        .max_w(px(1000.0))
                        .gap_3()
                        .child(
                            div().flex_1().min_w(px(180.0)).child(
                                TextField::new(
                                    "Seed switch IP (SSH port 22)",
                                    panel.endpoint.clone(),
                                )
                                .required(true),
                            ),
                        )
                        .child(
                            div()
                                .flex_1()
                                .min_w(px(180.0))
                                .child(self.discovery_identity_choices(panel, false, cx)),
                        ),
                )
                .child(
                    toggle_switch("discovery-preview-hops", panel.recursive, self.desktop.preferences.animations_enabled, "Multi-hop")
                        .w(px(130.0))
                        .when(enabled, |control| {
                            control.on_click(cx.listener(|app, _, _, cx| {
                                if let Some(panel) = app.discovery_mut().filter(|panel| {
                                    !panel.busy && panel.pending_switch_key.is_none()
                                }) {
                                    panel.recursive = !panel.recursive;
                                    cx.notify();
                                }
                            }))
                        }),
                )
                .child(
                    div()
                        .text_xs()
                        .text_color(rgb(MacTheme::TEXT_SECONDARY))
                        .child(if panel.recursive {
                            "Review a layer of SSH host keys, then read the approved switches together."
                        } else {
                            "Read neighbors one switch at a time. Unknown keys require verification."
                        }),
                );
        } else if panel.provider == Provider::Proxmox {
            source = source.child(self.proxmox_sign_in_fields(panel, cx));
        } else {
            source = source
                .child(
                    div().max_w(px(1000.0)).child(
                        TextField::new("HTTPS management origin", panel.endpoint.clone())
                            .required(true),
                    ),
                )
                .child(
                    div()
                        .flex()
                        .flex_wrap()
                        .max_w(px(1000.0))
                        .gap_3()
                        .child(
                            div().flex_1().min_w(px(190.0)).child(
                                TextField::new("Discovery username", panel.username.clone())
                                    .required(true),
                            ),
                        )
                        .child(
                            div().flex_1().min_w(px(190.0)).child(
                                PasswordField::new("Discovery password", panel.secret.clone())
                                    .required(true),
                            ),
                        ),
                )
                .child(
                    div()
                        .text_xs()
                        .text_color(rgb(MacTheme::TEXT_SECONDARY))
                        .child("Management credentials are not stored or assigned to VMs."),
                );
        }
        if matches!(panel.provider, Provider::Esxi | Provider::Vcenter) && !panel.busy {
            let endpoint = panel.endpoint.read(cx).value();
            let certificate_skip = vmware_target(
                panel.provider,
                endpoint,
                panel.unverified_management_endpoint.as_ref(),
            )
            .skips_certificate_verification();
            if https_origin_key(endpoint.trim(), 443).is_some() {
                source = source.child(
                    AppButton::control(
                        "vmware-skip-certificate-verification",
                        ButtonVariant::Secondary,
                        ButtonSize::Sm,
                        certificate_skip,
                    )
                    .child(if certificate_skip {
                        "Skip TLS verification once: On"
                    } else {
                        "Skip TLS verification once: Off"
                    })
                    .on_click(cx.listener(|app, _, _, cx| {
                        if let Some(panel) = app.discovery_mut().filter(|panel| {
                            !panel.busy
                                && matches!(panel.provider, Provider::Esxi | Provider::Vcenter)
                        }) {
                            let endpoint = panel.endpoint.read(cx).value();
                            if https_origin_key(endpoint.trim(), 443).is_some() {
                                let target = vmware_target(
                                    panel.provider,
                                    endpoint,
                                    panel.unverified_management_endpoint.as_ref(),
                                );
                                panel.issue = None;
                                panel.unverified_management_endpoint = (!target
                                    .skips_certificate_verification())
                                .then(|| (panel.provider, endpoint.to_owned()));
                                cx.notify();
                            }
                        }
                    })),
                );
            } else {
                source = source.child(
                    div()
                        .text_xs()
                        .text_color(rgb(MacTheme::TEXT_SECONDARY))
                        .child("Enter the VMware HTTPS origin to review the one-time TLS option."),
                );
            }
            if certificate_skip {
                source = source.child(notice_card(
                    NoticeKind::Warning,
                    None,
                    "The next attempt will not verify the VMware server identity. Someone intercepting the connection could read your management credentials. Prefer trusting your management CA.",
                ));
            }
        }
        let identity_editor = panel.identity_draft.as_ref().map(|draft| {
            let fields =
                div()
                    .id("discovery-identity-fields")
                    .flex()
                    .flex_wrap()
                    .min_h_0()
                    .max_h(px(128.0))
                    .overflow_y_scroll()
                    .gap_2()
                    .child(div().flex_1().min_w(px(152.0)).child(
                        TextField::new("New identity name", draft.name.clone()).required(true),
                    ))
                    .child(div().flex_1().min_w(px(152.0)).child(
                        TextField::new("Login username", draft.username.clone()).required(true),
                    ))
                    .child(div().flex_1().min_w(px(152.0)).child(
                        PasswordField::new("Login password", draft.password.clone()).required(true),
                    ));
            let actions = div()
                .id("discovery-identity-actions")
                .flex()
                .flex_shrink_0()
                .items_center()
                .flex_wrap()
                .gap_1()
                .when(!panel.busy, |actions| {
                    actions
                        .child(
                            AppButton::sized(
                                "discovery-save-identity",
                                "Create and select",
                                ButtonVariant::Primary,
                                ButtonSize::Sm,
                            )
                            .on_click(cx.listener(|app, _, _, cx| app.save_discovery_identity(cx))),
                        )
                        .child(
                            AppButton::sized(
                                "discovery-cancel-identity",
                                "Cancel",
                                ButtonVariant::Ghost,
                                ButtonSize::Sm,
                            )
                            .on_click(cx.listener(
                                |app, _, window, cx| {
                                    if let Some(panel) =
                                        app.discovery_mut().filter(|panel| !panel.busy)
                                    {
                                        if let Some(draft) = panel.identity_draft.take() {
                                            panel.issue = None;
                                            panel.identity_trigger_focus
                                                [usize::from(draft.windows)]
                                            .focus(window);
                                        }
                                        cx.notify();
                                    }
                                },
                            )),
                        )
                });
            #[cfg(feature = "monitoring-acceptance")]
            let actions = actions.track_scroll(&panel.identity_actions_bounds);
            div()
                .flex()
                .flex_col()
                .gap_1()
                .rounded_md()
                .p_2()
                .border_1()
                .border_color(rgb(MacTheme::SEPARATOR))
                .bg(rgb(MacTheme::SURFACE))
                .child(fields)
                .children(
                    panel
                        .issue
                        .as_ref()
                        .map(|error| self.discovery_error_label(error.clone(), cx)),
                )
                .child(actions)
        });
        let proxmox_otp_pending = panel.proxmox_challenge.is_some();
        let proxmox_skip = proxmox_verification(
            panel.provider,
            panel.endpoint.read(cx).value(),
            panel.unverified_management_endpoint.as_ref(),
        ) == CertificateVerification::SkipForAttempt;
        let collect_action =
            (!panel.busy && panel.identity_draft.is_none() && panel.pending_switch_key.is_none())
                .then(|| {
                    AppButton::new(
                        "discovery-collect",
                        if cdp {
                            "Discover neighbors"
                        } else if proxmox_otp_pending {
                            "Verify & read inventory"
                        } else if proxmox_skip {
                            "Connect without verification"
                        } else if panel.provider == Provider::Proxmox
                            && panel.proxmox_auth == SignInMethod::Password
                        {
                            "Connect & read inventory"
                        } else if vmware_target(
                            panel.provider,
                            panel.endpoint.read(cx).value(),
                            panel.unverified_management_endpoint.as_ref(),
                        )
                        .skips_certificate_verification()
                        {
                            "Read VM inventory without verification"
                        } else {
                            "Read VM inventory"
                        },
                        ButtonVariant::Primary,
                    )
                    .on_click(cx.listener(|app, _, _, cx| app.collect_managed_inventory(None, cx)))
                });
        if panel.busy {
            body = body.child(notice_card(NoticeKind::Info, None, "Working…"));
        }
        let (source, connect_action) = if has_preview {
            (source.children(collect_action), None)
        } else {
            (source, collect_action)
        };
        let mut settings = div()
            .id("discovery-open-settings")
            .flex()
            .flex_col()
            .gap_2();
        if panel.source_expanded {
            if has_preview {
                settings = settings.child(source.w_full());
            } else {
                let (icon, label, text) = if proxmox_otp_pending {
                    (
                        "discovery_otp",
                        "Verify your sign-in",
                        "Proxmox requires an authenticator code.",
                    )
                } else if cdp {
                    (
                        "discovery_ssh_trust",
                        "SSH host-key verification",
                        if panel.recursive {
                            "Approve verified SSH keys one layer at a time, then review the complete inventory."
                        } else {
                            "Review unfamiliar fingerprints before saving a key. Use Read neighbor on each additional switch. Changed keys remain blocked."
                        },
                    )
                } else {
                    ("discovery_credentials", "Credentials stay separate",
                     "Management credentials only read inventory. Choose separate SSH and RDP identities in Import settings.")
                };
                let aside_heading = discovery_card_heading(
                    crate::ui::icon::render_icon(icon, false, DISCOVERY_GUIDANCE_ICON_SIZE),
                    label,
                );
                #[cfg(feature = "monitoring-acceptance")]
                let aside_heading = aside_heading.track_scroll(&panel.connect_card_headings[1]);
                let aside = discovery_connect_card()
                    .child(aside_heading)
                    .child(discovery_description(text))
                    .when(proxmox_otp_pending, |card| {
                        card.child(panel.proxmox_otp.field("Authenticator code"))
                    })
                    .when(
                        panel
                            .proxmox_challenge
                            .as_ref()
                            .is_some_and(|(_, verification)| {
                                *verification == CertificateVerification::SkipForAttempt
                            }),
                        |card| {
                            card.child(notice_card(
                                NoticeKind::Warning,
                                None,
                                "Server identity is not verified for this attempt.",
                            ))
                        },
                    );
                settings = settings.child(discovery_connect_columns(
                    source,
                    aside,
                    proxmox_otp_pending,
                ));
            }
        } else if has_preview && panel.import_settings_expanded && !cdp {
            let mut review = div()
                .flex()
                .flex_wrap()
                .items_end()
                .gap_3()
                .p_3()
                .rounded_lg()
                .border_1()
                .border_color(rgb(MacTheme::SEPARATOR))
                .bg(rgb(MacTheme::SURFACE))
                .child(discovery_section_title(
                    "Group identities",
                    "Choose credentials for the imported hosts.",
                ));
            for windows in [false, true] {
                if panel.rows.iter().any(|row| {
                    if windows {
                        row.offers_rdp(panel.provider)
                    } else {
                        row.offers_ssh(panel.provider)
                    }
                }) {
                    review = review.child(
                        div()
                            .flex_1()
                            .min_w(px(165.0))
                            .child(self.discovery_identity_choices(panel, windows, cx)),
                    );
                }
            }
            settings = settings.child(review);
        }
        if let Some(editor) = identity_editor {
            // Keep Save/Cancel outside the clipped source settings and next
            // to the draft; opening an identity must not hide its own actions.
            body = body.child(editor);
        } else if has_preview && (panel.source_expanded || panel.import_settings_expanded) {
            body = body.child(settings.max_h(px(220.0)).overflow_y_scroll());
        } else if !has_preview {
            body = body.child(settings);
        }
        if let Some(error) = panel
            .issue
            .as_ref()
            .filter(|_| panel.rows.is_empty() && panel.identity_draft.is_none())
        {
            body = body.child(self.discovery_error_label(error.clone(), cx));
        }
        if let Some(result) = panel.result.as_ref().filter(|_| panel.rows.is_empty()) {
            body = body.child(notice_card(NoticeKind::Info, None, result.clone()));
        }
        let visible_rows = panel.visible_rows(cx);
        let visible = visible_rows.len();
        let mut container = div().flex().flex_1().flex_col().min_h_0().child(body);
        if !has_preview {
            if let Some(review) = self.cdp_key_review(panel, cx) {
                return container.child(review.flex_shrink_0());
            }
            if let Some(action) = connect_action {
                container = container.child(
                    div()
                        .flex()
                        .flex_wrap()
                        .items_center()
                        .flex_shrink_0()
                        .justify_between()
                        .gap_2()
                        .mt_2()
                        .pt_3()
                        .border_t_1()
                        .border_color(rgb(MacTheme::SEPARATOR))
                        .child(discovery_section_title(
                            if proxmox_otp_pending {
                                "Waiting for verification"
                            } else if panel.result.is_some() {
                                "No profiles to import"
                            } else {
                                "No inventory read yet"
                            },
                            "Profiles are created only after you review and import.",
                        ))
                        .child(
                            div()
                                .flex()
                                .flex_wrap()
                                .items_center()
                                .gap_2()
                                .when(proxmox_otp_pending, |actions| {
                                    actions.child(
                                        AppButton::sized(
                                            "proxmox-cancel-otp",
                                            "Cancel & edit",
                                            ButtonVariant::Secondary,
                                            ButtonSize::Md,
                                        )
                                        .on_click(
                                            cx.listener(|app, _, _, cx| {
                                                if let Some(panel) =
                                                    app.discovery_mut().filter(|p| !p.busy)
                                                {
                                                    panel.proxmox_challenge = None;
                                                    panel.proxmox_otp.clear(cx);
                                                    panel.issue = None;
                                                    cx.notify();
                                                }
                                            }),
                                        ),
                                    )
                                })
                                .child(action),
                        ),
                );
            }
            return container;
        }
        // While editing, reserve the results viewport for the draft and any
        // validation errors. The rows and their selections stay in the panel.
        if has_preview && panel.identity_draft.is_none() {
            if let Some(summary) = &panel.cdp_layer_summary {
                container = container.child(notice_card(NoticeKind::Info, None, summary.clone()));
            }
            if panel.provider == Provider::Proxmox {
                let missing = panel
                    .rows
                    .iter()
                    .filter(|row| !row.has_usable_address(cx))
                    .count();
                if missing > 0 {
                    container = container.child(notice_card(
                        NoticeKind::Warning,
                        None,
                        format!("{missing} {} no usable IP. Check QEMU Guest Agent and discovery permissions, or enter a verified IP.",
                            if missing == 1 { "VM has" } else { "VMs have" }),
                    ));
                }
            }
            if cdp && !panel.recursive {
                let seed = panel.reviewed_source.as_deref().unwrap_or("Seed switch");
                let identity = panel
                    .ssh_identity
                    .and_then(|id| self.identities.iter().find(|item| item.id == id))
                    .map(|item| item.name.as_str());
                let summary =
                    identity.map_or_else(|| seed.to_owned(), |name| format!("{seed} · {name}"));
                let mut details = div()
                    .flex()
                    .flex_col()
                    .gap_1()
                    .p_2()
                    .rounded_md()
                    .border_1()
                    .border_color(rgb(MacTheme::SEPARATOR))
                    .bg(rgb(MacTheme::SURFACE))
                    .child(
                        div()
                            .text_sm()
                            .font_weight(FontWeight::SEMIBOLD)
                            .truncate()
                            .child(summary),
                    );
                {
                    let queued = panel
                        .rows
                        .iter()
                        .filter_map(|row| reviewed_ip(row.address.read(cx).value()))
                        .filter(|address| !panel.visited.contains(address))
                        .collect::<BTreeSet<_>>()
                        .len();
                    let waiting = if panel.pending_switch_key.is_some() {
                        " · SSH key review required"
                    } else if panel.visited.len() >= MAX_MANUAL_CDP_READS {
                        " · Preview limit reached"
                    } else {
                        ""
                    };
                    details = details.child(
                        div()
                            .text_xs()
                            .text_color(rgb(MacTheme::TEXT_SECONDARY))
                            .child(format!(
                                "{queued} {} waiting for review{waiting}",
                                if queued == 1 { "neighbor" } else { "neighbors" }
                            )),
                    );
                }
                container = container.child(details);
            }
            container = container.child(self.discovery_results_toolbar(panel, &visible_rows, cx));
            if visible == 0 {
                container = container.child(
                    div()
                        .flex_1()
                        .p_3()
                        .text_sm()
                        .child("No results match these filters."),
                );
            } else {
                let weak = cx.entity().downgrade();
                let panel_id = panel.id;
                let results = gpui::uniform_list(
                    ("discovery-results", panel.filter.entity_id()),
                    visible,
                    move |range, _, cx| {
                        weak.update(cx, |app, cx| {
                            app.infra_modal
                                .as_ref()
                                .and_then(|modal| modal.managed.as_ref())
                                .filter(|panel| {
                                    panel.id == panel_id && panel.scope == app.current_vault_scope()
                                })
                                .map_or_else(Vec::new, |panel| {
                                    range
                                        .filter_map(|position| {
                                            let index = *visible_rows.get(position)?;
                                            let row = panel.rows.get(index)?;
                                            Some(
                                                app.render_discovery_result_row(
                                                    panel, row, index, cx,
                                                ),
                                            )
                                        })
                                        .collect()
                                })
                        })
                        .unwrap_or_default()
                    },
                )
                .track_scroll(panel.results_scroll.clone())
                .size_full();
                let table_header = discovery_table_header(panel.provider, !panel.recursive);
                #[cfg(feature = "monitoring-acceptance")]
                let table_header = table_header.track_scroll(&panel.result_header_bounds);
                container = container.child(
                    div()
                        .flex_1()
                        .min_h_0()
                        .mt_2()
                        .overflow_hidden()
                        .border_1()
                        .rounded_md()
                        .border_color(rgb(MacTheme::SEPARATOR))
                        .bg(rgb(MacTheme::SURFACE))
                        .flex().flex_col()
                        .child(table_header)
                        .child(shellumi_ui::components::scrollbar::with_uniform_list_vertical_scrollbar(
                            results, &panel.results_scroll, panel.results_scroll_grab.clone(),
                        )),
                );
            }
        }
        if let Some(review) = self.cdp_key_review(panel, cx) {
            container = container.child(review.flex_shrink_0());
        }
        if panel.rows.is_empty() {
            return container;
        }

        let selected: usize = panel
            .rows
            .iter()
            .filter(|row| !panel.only_addressed || row.has_usable_address(cx))
            .map(|row| {
                let (ssh, rdp) = row.selected_protocols(panel.provider);
                usize::from(ssh) + usize::from(rdp)
            })
            .sum();
        let interactive =
            !panel.busy && panel.identity_draft.is_none() && panel.pending_switch_key.is_none();
        let status = if let Some(result) = panel.result.as_ref() {
            result.clone()
        } else if selected == 0 {
            format!(
                "{visible} of {} results · Select a connection type to enable import.",
                panel.rows.len()
            )
        } else {
            format!("{selected} profiles selected across all results")
        };
        let mut footer = div()
            .id("discovery-import-footer")
            .flex()
            .flex_col()
            .flex_shrink_0()
            .gap_2()
            .pt_3()
            .mt_2()
            .border_t_1()
            .border_color(rgb(MacTheme::SEPARATOR))
            .child(
                div()
                    .flex()
                    .flex_wrap()
                    .items_center()
                    .gap_3()
                    .child(
                        div()
                            .text_sm()
                            .font_weight(FontWeight::SEMIBOLD)
                            .child("Destination group"),
                    )
                    .child(div().w(px(235.0)).max_w_full().child(panel.group.clone()))
                    .when(panel.provider == Provider::Vcenter, |row| {
                        row.child(
                            div()
                                .text_xs()
                                .text_color(rgb(MacTheme::TEXT_SECONDARY))
                                .child("ESXi subgroups are created for the selected VMs."),
                        )
                    })
                    .when(cdp, |row| {
                        row.child(
                            div()
                                .text_xs()
                                .text_color(rgb(MacTheme::TEXT_SECONDARY))
                                .child("Imported switches inherit the seed SSH identity."),
                        )
                    }),
            );
        #[cfg(feature = "monitoring-acceptance")]
        {
            footer = footer.track_scroll(&panel.import_footer_bounds);
        }
        if let Some(error) = panel
            .issue
            .as_ref()
            .filter(|_| panel.identity_draft.is_none())
        {
            footer = footer.child(self.discovery_error_label(error.clone(), cx));
        }
        let import_limitation = self.managed_discovery_import_limitation();
        if let Some(limitation) = import_limitation {
            footer = footer.child(
                div()
                    .text_xs()
                    .text_color(rgb(MacTheme::TEXT_SECONDARY))
                    .child(limitation),
            );
        }
        let mut actions = div().flex().flex_wrap().items_center().gap_2();
        if interactive && visible > 0 {
            actions = actions.child(
                AppButton::sized(
                    "discovery-select-all-shown",
                    "Select all shown",
                    ButtonVariant::Secondary,
                    ButtonSize::Sm,
                )
                .tooltip(|_, cx| {
                    cx.new(|_| {
                        AppTooltip(
                    "Select shown rows with a chosen IP. Use RDP for Windows, SSH otherwise.".into()
                )
                    })
                    .into()
                })
                .on_click(cx.listener(|app, _, _, cx| app.set_bulk_discovery_selection(true, cx))),
            );
        }
        if interactive && panel.rows.iter().any(|row| row.ssh || row.rdp) {
            actions = actions.child(
                AppButton::sized(
                    "discovery-select-none",
                    "Select none",
                    ButtonVariant::Secondary,
                    ButtonSize::Sm,
                )
                .tooltip(|_, cx| {
                    cx.new(|_| AppTooltip("Clear selection, including filtered-out rows.".into()))
                        .into()
                })
                .on_click(cx.listener(|app, _, _, cx| app.set_bulk_discovery_selection(false, cx))),
            );
        }
        if panel.imported_group.is_some() && interactive {
            actions = actions.child(
                AppButton::sized(
                    "discovery-open-imported-group",
                    "Open group in Hosts",
                    ButtonVariant::Secondary,
                    ButtonSize::Sm,
                )
                .on_click(
                    cx.listener(|app, _, window, cx| app.open_imported_discovery_group(window, cx)),
                ),
            );
        }
        if interactive && selected > 0 && import_limitation.is_none() {
            actions = actions.child(
                AppButton::new(
                    "discovery-import",
                    "Import selected profiles",
                    ButtonVariant::Primary,
                )
                .on_click(cx.listener(|app, _, _, cx| app.import_managed_preview(cx))),
            );
        } else {
            actions = actions.child(AppButton::disabled(
                "Import selected profiles",
                ButtonSize::Md,
            ));
        }
        container = container.child(
            footer.child(
                div()
                    .flex()
                    .flex_wrap()
                    .items_center()
                    .gap_2()
                    .justify_between()
                    .child(
                        div()
                            .flex()
                            .flex_col()
                            .gap_1()
                            .child(
                                div()
                                    .text_sm()
                                    .font_weight(FontWeight::SEMIBOLD)
                                    .child(status),
                            )
                            .when(selected > 0 && panel.result.is_none(), |details| {
                                details.child(
                                    div()
                                        .text_xs()
                                        .text_color(rgb(MacTheme::TEXT_SECONDARY))
                                        .child(format!(
                                            "{visible} of {} results match the current filter",
                                            panel.rows.len()
                                        )),
                                )
                            }),
                    )
                    .child(actions),
            ),
        );
        container
    }
}

impl Shellumi {
    fn proxmox_sign_in_fields(&self, panel: &DiscoveryPanel, cx: &mut Context<Self>) -> Div {
        let token = panel.proxmox_auth == SignInMethod::ApiToken;
        let locked = panel.busy || panel.proxmox_challenge.is_some();
        let endpoint = panel.endpoint.read(cx).value();
        let skip = proxmox_verification(
            panel.provider,
            endpoint,
            panel.unverified_management_endpoint.as_ref(),
        ) == CertificateVerification::SkipForAttempt;
        let account_label = if token {
            "API token ID (user@realm!token)"
        } else {
            "Username (with realm)"
        };
        let secret_label = if token {
            "API token secret"
        } else {
            "Password"
        };
        let fields = div().flex().flex_col().gap_3();
        if locked {
            return fields
                .child(
                    div()
                        .flex()
                        .flex_col()
                        .gap_1()
                        .child("HTTPS management origin")
                        .child(div().text_sm().truncate().child(endpoint.to_owned())),
                )
                .child(
                    div().flex().flex_col().gap_1().child(account_label).child(
                        div()
                            .text_sm()
                            .truncate()
                            .child(panel.username.read(cx).value().to_owned()),
                    ),
                )
                .child(discovery_section_title(
                    secret_label,
                    if panel.proxmox_challenge.is_some() {
                        "Password accepted. Fields are locked while you verify."
                    } else {
                        "Reading from this source…"
                    },
                ));
        }
        let row = [
            (
                "proxmox-auth-password",
                "Username & password",
                SignInMethod::Password,
            ),
            ("proxmox-auth-token", "API token", SignInMethod::ApiToken),
        ]
        .into_iter()
        .enumerate()
        .fold(
            segmented_group("proxmox-auth-method", SegmentSize::Standard).max_w(px(320.0)),
            |row, (index, (id, label, method))| {
                row.child(
                    segment(
                        id,
                        label,
                        SegmentSize::Standard,
                        method == panel.proxmox_auth,
                        index == 0,
                        true,
                        &panel.proxmox_auth_focus[index],
                    )
                    .on_click(cx.listener(move |app, _, _, cx| app.select_proxmox_auth(method, cx)))
                    .on_key_down(cx.listener(
                        move |app, event: &gpui::KeyDownEvent, window, cx| {
                            let index = match event.keystroke.key.as_str() {
                                "enter" | "space" => index,
                                "left" | "home" => 0,
                                "right" | "end" => 1,
                                _ => return,
                            };
                            app.select_proxmox_auth(
                                if index == 0 {
                                    SignInMethod::Password
                                } else {
                                    SignInMethod::ApiToken
                                },
                                cx,
                            );
                            if let Some(panel) = app.discovery_mut() {
                                panel.proxmox_auth_focus[index].focus(window);
                            }
                            cx.stop_propagation();
                        },
                    )),
                )
            },
        );
        fields
            .child(TextField::new("HTTPS management origin", panel.endpoint.clone()).required(true))
            .child(div().flex().flex_col().gap_1()
                .child(div().text_xs().text_color(rgb(MacTheme::TEXT_SECONDARY)).child("Sign-in method"))
                .child(row))
            .child(div().flex().flex_wrap().gap_3()
                .child(div().flex_1().min_w(px(190.0)).child(TextField::new(account_label, panel.username.clone()).required(true)))
                .child(div().flex_1().min_w(px(190.0)).child(PasswordField::new(secret_label, panel.secret.clone()).required(true))))
            .when(https_origin_key(endpoint.trim(), 8006).is_some(), |fields| fields.child(
                AppButton::control("proxmox-skip-certificate-verification", ButtonVariant::Secondary, ButtonSize::Sm, skip)
                    .child(if skip { "Skip TLS verification once: On" } else { "Skip TLS verification once: Off" })
                    .on_click(cx.listener(|app, _, _, cx| {
                        if let Some(panel) = app.discovery_mut().filter(|p| p.provider == Provider::Proxmox && !p.busy && p.proxmox_challenge.is_none()) {
                            let endpoint = panel.endpoint.read(cx).value();
                            if https_origin_key(endpoint.trim(), 8006).is_some() {
                                let already_skips = proxmox_verification(panel.provider, endpoint, panel.unverified_management_endpoint.as_ref()) == CertificateVerification::SkipForAttempt;
                                panel.unverified_management_endpoint = (!already_skips).then(|| (Provider::Proxmox, endpoint.to_owned()));
                                cx.notify();
                            }
                        }
                    })),
            ))
            .when(skip, |fields| fields.child(notice_card(
                NoticeKind::Warning,
                None,
                "This discovery attempt will not verify the Proxmox server. An impostor could capture your password, code, or API token.",
            )))
    }

    fn select_proxmox_auth(&mut self, method: SignInMethod, cx: &mut Context<Self>) {
        if let Some(panel) = self.discovery_mut().filter(|p| {
            p.provider == Provider::Proxmox
                && !p.busy
                && p.proxmox_challenge.is_none()
                && p.proxmox_auth != method
        }) {
            panel.proxmox_auth = method;
            panel.unverified_management_endpoint = None;
            panel
                .username
                .update(cx, |input, cx| input.set_value("", cx));
            panel.secret.update(cx, |input, cx| input.clear_secret(cx));
            panel.issue = None;
            cx.notify();
        }
    }

    fn render_discovery_result_row(
        &self,
        panel: &DiscoveryPanel,
        row: &Row,
        index: usize,
        cx: &mut Context<Self>,
    ) -> gpui::Stateful<Div> {
        #[cfg(feature = "monitoring-acceptance")]
        panel
            .rendered_result_rows
            .set(panel.rendered_result_rows.get() + 1);
        let cdp = panel.provider == Provider::Cdp;
        let logo = row
            .item
            .os_icon
            .as_deref()
            .and_then(shellumi_core::host_logo::icon_name);
        let description = row
            .reported_os()
            .and_then(shellumi_core::host_logo::label)
            .or((!cdp).then_some("OS unknown"))
            .unwrap_or_default();
        let name_cell = div().flex_1().min_w_0().child(
            div()
                .flex()
                .gap_2()
                .items_center()
                .child(div().flex_shrink_0().child(crate::ui::icon::render_icon(
                    logo.unwrap_or(if cdp { "os_cisco_switch" } else { "hosts" }),
                    false,
                    22.0,
                )))
                .child(
                    div()
                        .flex()
                        .flex_col()
                        .min_w_0()
                        .child(
                            div()
                                .truncate()
                                .text_sm()
                                .font_weight(FontWeight::SEMIBOLD)
                                .child(row.item.name.clone()),
                        )
                        .when(!description.is_empty(), |row| {
                            row.child(
                                div()
                                    .truncate()
                                    .text_xs()
                                    .text_color(rgb(MacTheme::TEXT_SECONDARY))
                                    .child(description),
                            )
                        }),
                ),
        );
        let mut picks = div()
            .w(px(discovery_profile_width(panel.provider)))
            .flex()
            .flex_shrink_0()
            .gap_1p5();
        if !panel.busy && panel.pending_switch_key.is_none() {
            for windows in [false, true] {
                if (windows && !row.offers_rdp(panel.provider))
                    || (!windows && !row.offers_ssh(panel.provider))
                {
                    continue;
                }
                let value = if windows { row.rdp } else { row.ssh };
                picks = picks.child(
                    AppButton::control(
                        (
                            if windows {
                                "discovery-select-rdp"
                            } else {
                                "discovery-select-ssh"
                            },
                            index,
                        ),
                        ButtonVariant::Secondary,
                        ButtonSize::Sm,
                        value,
                    )
                    .child(if windows {
                        if value {
                            "✓ RDP"
                        } else {
                            "RDP"
                        }
                    } else if value {
                        "✓ SSH"
                    } else {
                        "SSH"
                    })
                    .on_click(cx.listener(move |app, _, _, cx| {
                        if let Some(panel) = app.discovery_mut().filter(|panel| !panel.busy) {
                            let Some(row) = panel.rows.get_mut(index) else {
                                return;
                            };
                            if windows && row.offers_rdp(panel.provider) {
                                row.rdp = !row.rdp;
                            } else if !windows && row.offers_ssh(panel.provider) {
                                row.ssh = !row.ssh;
                            } else {
                                return;
                            }
                            panel.result = None;
                            cx.notify();
                        }
                    })),
                );
            }
        }
        let cdp_status = if cdp && !panel.recursive {
            let ip = reviewed_ip(row.address.read(cx).value());
            let waiting_for_key = panel
                .pending_switch_key
                .as_ref()
                .is_some_and(|pending| pending.neighbor == Some(index));
            let already_read = ip.is_some_and(|address| panel.visited.contains(&address));
            let status = div()
                .w(px(CDP_REVIEW_WIDTH))
                .min_w_0()
                .px_1()
                .text_xs()
                .text_color(rgb(MacTheme::TEXT_SECONDARY));
            Some(if waiting_for_key {
                status.child("SSH key review required")
            } else if already_read {
                status.child("Read")
            } else if ip.is_none() {
                status.child("Choose a management IP")
            } else if !panel.busy
                && panel.pending_switch_key.is_none()
                && panel.visited.len() < MAX_MANUAL_CDP_READS
            {
                status.child(
                    AppButton::sized(
                        ("discovery-read-neighbor", index),
                        "Read neighbor",
                        ButtonVariant::Ghost,
                        ButtonSize::Sm,
                    )
                    .on_click(cx.listener(move |app, _, _, cx| {
                        app.collect_managed_inventory(Some(index), cx)
                    })),
                )
            } else {
                status.child("Not read")
            })
        } else {
            None
        };
        div()
            .id(("discovery-result-row", index))
            .h(px(56.0))
            .w_full()
            .flex()
            .items_center()
            .gap_2()
            .px_3()
            .py_2()
            .border_t_1()
            .border_color(rgb(MacTheme::SEPARATOR))
            .when(
                row.has_selection(panel.provider) || panel.ip_jump == Some(index),
                |line| line.bg(rgb(MacTheme::SURFACE_ACTIVE)),
            )
            .child(name_cell)
            .when(panel.provider == Provider::Vcenter, |line| {
                line.child(
                    div()
                        .w(px(ESXI_HOST_WIDTH))
                        .min_w_0()
                        .text_xs()
                        .text_color(rgb(MacTheme::TEXT_SECONDARY))
                        .truncate()
                        .child(
                            row.item
                                .host
                                .as_ref()
                                .map_or("Unassigned", |(_, host)| host.as_str())
                                .to_owned(),
                        ),
                )
            })
            .child(self.discovery_address_field(panel, row, index, cx))
            .child(picks)
            .children(cdp_status)
    }

    fn discovery_results_toolbar(
        &self,
        panel: &DiscoveryPanel,
        visible: &[usize],
        cx: &mut Context<Self>,
    ) -> Div {
        let mut toolbar = div()
            .mt_2()
            .flex()
            .flex_wrap()
            .flex_shrink_0()
            .items_center()
            .gap_2()
            .child(div().flex_1().min_w(px(150.)).child(panel.filter.clone()));
        if panel.provider == Provider::Cdp {
            return toolbar;
        }
        for (id, title, on) in [
            (
                "discovery-only-addressed",
                "Hide VMs without IPs",
                panel.only_addressed,
            ),
            (
                "discovery-only-multiple-ip",
                "Multiple IPs only",
                panel.only_multiple_ips,
            ),
        ] {
            toolbar = toolbar.child(
                AppButton::control(id, ButtonVariant::Secondary, ButtonSize::Sm, on)
                    .child(title)
                    .on_click(cx.listener(move |app, _, _, cx| {
                        if let Some(panel) = app.discovery_mut() {
                            if id == "discovery-only-addressed" {
                                panel.only_addressed = !panel.only_addressed;
                            } else {
                                panel.only_multiple_ips = !panel.only_multiple_ips;
                            }
                            panel.reset_result_position();
                            cx.notify();
                        }
                    })),
            );
        }
        let mut count = 0;
        let mut current = None;
        for index in visible
            .iter()
            .copied()
            .filter(|&index| panel.rows[index].item.addresses.len() > 1)
        {
            count += 1;
            if panel.ip_jump == Some(index) {
                current = Some(count);
            }
        }
        if count != 0 {
            toolbar = toolbar.child(
                div()
                    .flex()
                    .flex_shrink_0()
                    .items_center()
                    .gap_1()
                    .child(
                        div()
                            .text_xs()
                            .text_color(rgb(MacTheme::TEXT_SECONDARY))
                            .child(current.map_or_else(
                                || format!("{count} with multiple IPs"),
                                |i| format!("{i}/{count} with multiple IPs"),
                            )),
                    )
                    .children([false, true].into_iter().map(|forward| {
                        let label = if forward {
                            "Next VM with multiple IPs"
                        } else {
                            "Previous VM with multiple IPs"
                        };
                        AppButton::sized(
                            ("discovery-jump-multiple-ip", usize::from(forward)),
                            if forward { "↓" } else { "↑" },
                            ButtonVariant::Secondary,
                            ButtonSize::Sm,
                        )
                        .tooltip(move |_, cx| cx.new(|_| AppTooltip(label.into())).into())
                        .on_click(cx.listener(move |app, _, _, cx| {
                            if let Some(panel) = app.discovery_mut() {
                                panel.jump_to_multiple_ip_row(forward, cx);
                                cx.notify();
                            }
                        }))
                    })),
            );
        }
        toolbar
    }
}

impl Shellumi {
    fn discovery_address_field(
        &self,
        panel: &DiscoveryPanel,
        row: &Row,
        index: usize,
        cx: &mut Context<Self>,
    ) -> Div {
        let field = div()
            .w(px(DISCOVERY_IP_WIDTH))
            .max_w_full()
            .min_w(px(110.0));
        if panel.busy || row.item.addresses.len() < 2 {
            return field.child(row.address.clone());
        }

        let panel_id = panel.id;
        let highlight = panel
            .address_picker
            .filter(|(open_row, _)| *open_row == index)
            .map(|(_, item)| item);
        let expanded = highlight.is_some();
        let current = reviewed_ip(row.address.read(cx).value());
        let count = row.item.addresses.len();
        let caret = AppButton::control(
            ("discovery-address-picker", index),
            ButtonVariant::Secondary,
            ButtonSize::Sm,
            expanded,
        )
        .child(if expanded { "▴" } else { "▾" })
        .tooltip(|_, cx| {
            cx.new(|_| AppTooltip("Discovered IP addresses".into()))
                .into()
        })
        .on_click(cx.listener(move |app, _, window, cx| {
            let Some(panel) = app
                .discovery_mut()
                .filter(|panel| panel.id == panel_id && !panel.busy)
            else {
                return;
            };
            if panel.address_picker.is_some_and(|(row, _)| row == index) {
                panel.address_picker = None;
            } else if let Some(row) = panel.rows.get(index) {
                row.address.focus_handle(cx).focus(window);
                panel.address_menu_scroll = gpui::ScrollHandle::new();
                panel.address_picker = Some((index, None));
            }
            cx.notify();
        }));

        let mut trigger = div()
            .id(("discovery-address-field", index))
            .flex()
            .items_center()
            .gap_1()
            .capture_key_down(cx.listener(move |app, event: &gpui::KeyDownEvent, _, cx| {
                let Some(panel) = app
                    .discovery_mut()
                    .filter(|panel| panel.id == panel_id && !panel.busy)
                else {
                    return;
                };
                let highlight = panel
                    .address_picker
                    .filter(|(row, _)| *row == index)
                    .map(|(_, item)| item);
                match (event.keystroke.key.as_str(), highlight) {
                    ("down" | "up", current) => {
                        if current.is_none() {
                            panel.address_menu_scroll = gpui::ScrollHandle::new();
                        }
                        let item = match (event.keystroke.key.as_str(), current.flatten()) {
                            ("down", Some(item)) => (item + 1).min(count - 1),
                            ("up", Some(item)) => item.saturating_sub(1),
                            ("up", None) => count - 1,
                            _ => 0,
                        };
                        panel.address_picker = Some((index, Some(item)));
                        panel.address_menu_scroll.scroll_to_item(item);
                    }
                    ("enter", Some(Some(item))) => {
                        panel.choose_address_hint(index, item, cx);
                    }
                    ("enter" | "escape", Some(_)) => panel.address_picker = None,
                    _ => return,
                }
                cx.stop_propagation();
                cx.notify();
            }))
            .child(div().flex_1().min_w_0().child(row.address.clone()))
            .child(caret);
        if expanded {
            trigger = trigger.track_scroll(&panel.address_trigger_bounds);
        }

        let menu = expanded.then(|| {
            let anchor = panel.address_trigger_bounds.clone();
            let mut menu = div()
                .id(("discovery-address-options", index))
                .track_scroll(&panel.address_menu_scroll)
                .on_mouse_down_out(
                    cx.listener(move |app, event: &gpui::MouseDownEvent, _, cx| {
                        if anchor.bounds().contains(&event.position) {
                            return;
                        }
                        if let Some(panel) =
                            app.discovery_mut().filter(|panel| panel.id == panel_id)
                        {
                            panel.address_picker = None;
                            cx.notify();
                        }
                    }),
                );
            for (item, ip) in row.item.addresses.iter().copied().enumerate() {
                let active = highlight
                    .flatten()
                    .map_or(current == Some(ip), |highlighted| highlighted == item);
                menu = menu.child(
                    combo_box_option(("discovery-address-option", item), ip.to_string(), active)
                        .on_click(cx.listener(move |app, _, _, cx| {
                            if let Some(panel) = app
                                .discovery_mut()
                                .filter(|panel| panel.id == panel_id && !panel.busy)
                            {
                                panel.choose_address_hint(index, item, cx);
                                cx.notify();
                            }
                        })),
                );
            }
            menu
        });
        field.child(combo_box(trigger, menu, DISCOVERY_IP_WIDTH))
    }
}

fn matches_discovery_filter(row: &Row, query: &str, cx: &App) -> bool {
    query.is_empty()
        || row.search_text.contains(query)
        || row.address.read(cx).value().contains(query)
}

const DISCOVERY_IP_WIDTH: f32 = 224.0;
const ESXI_HOST_WIDTH: f32 = 162.0;
const CDP_REVIEW_WIDTH: f32 = 132.0;

fn discovery_profile_width(provider: Provider) -> f32 {
    if provider == Provider::Cdp {
        67.0
    } else {
        120.0
    }
}

fn discovery_table_header(provider: Provider, multi_hop: bool) -> gpui::Stateful<Div> {
    let cdp = provider == Provider::Cdp;
    let column =
        |width: f32, label: &'static str| div().w(px(width)).min_w_0().truncate().child(label);
    div()
        .id("managed-discovery-table-header")
        .w_full()
        .h(px(32.0))
        .flex()
        .flex_shrink_0()
        .items_center()
        .gap_2()
        .px_3()
        .text_xs()
        .font_weight(FontWeight::SEMIBOLD)
        .text_color(rgb(MacTheme::TEXT_SECONDARY))
        .child(div().flex_1().min_w_0().truncate().child(if cdp {
            "NEIGHBOR"
        } else {
            "VIRTUAL MACHINE"
        }))
        .when(provider == Provider::Vcenter, |row| {
            row.child(column(ESXI_HOST_WIDTH, "ESXi HOST"))
        })
        .child(
            column(
                DISCOVERY_IP_WIDTH,
                if cdp { "MANAGEMENT IP" } else { "GUEST IP" },
            )
            .min_w(px(110.0)),
        )
        .child(
            column(
                discovery_profile_width(provider),
                if cdp { "PROFILE" } else { "IMPORT PROFILES" },
            )
            .flex_shrink_0(),
        )
        .when(cdp && multi_hop, |row| {
            row.child(column(CDP_REVIEW_WIDTH, "CDP STATUS").px_1())
        })
}

fn managed_discovery_title(panel: &DiscoveryPanel, has_preview: bool) -> gpui::Stateful<Div> {
    let provider = panel.provider;
    let (title, description) = match (provider, has_preview) {
        (Provider::Cdp, true) => (
            "Review discovered neighbors".into(),
            "Choose management IPs and SSH profiles.",
        ),
        (Provider::Cdp, false) => (
            "Read Cisco CDP neighbors".into(),
            "Use a seed switch and an SSH identity to read its reported neighbors.",
        ),
        (_, true) => (
            "Review VM inventory".into(),
            "Choose a guest IP and the supported profiles to import.",
        ),
        (_, false) => (
            format!("Connect to {}", provider.card().1),
            "Read the inventory with management credentials. Nothing is imported yet.",
        ),
    };
    let heading = discovery_heading(title, description).id("managed-discovery-heading");
    #[cfg(feature = "monitoring-acceptance")]
    let heading = heading.track_scroll(&panel.connect_heading_bounds);
    heading
}

fn discovery_section_title(title: impl Into<gpui::SharedString>, description: &'static str) -> Div {
    div()
        .flex()
        .flex_col()
        .gap_1()
        .child(
            div()
                .text_sm()
                .font_weight(FontWeight::SEMIBOLD)
                .child(title.into()),
        )
        .child(
            div()
                .text_xs()
                .text_color(rgb(MacTheme::TEXT_SECONDARY))
                .child(description),
        )
}

async fn create_discovery_identity(
    path: &str,
    scope: &VaultScope,
    key: &shellumi_core::VaultKey,
    name: String,
    username: String,
    password: SecretString,
) -> Result<i64, String> {
    let mut store = HostStore::open_existing_with_key(path, Some(key))
        .await
        .map_err(|e| e.to_string())?;
    store.set_vault_id(shellumi_core::VaultId::new(&scope.vault_id).map_err(|e| e.to_string())?);
    let identity =
        shellumi_core::NewIdentity::new(&name, &username, shellumi_core::AuthMethod::Password)
            .map_err(|e| e.to_string())?;
    store
        .save_password_identity_in_vault(None, &identity, key, Some(&password))
        .await
        .map_err(|e| e.to_string())
}

#[cfg(feature = "monitoring-acceptance")]
#[doc(hidden)]
pub fn verify_discovery_connect_layout(cx: &mut gpui::App) {
    use gpui::{size, WindowBounds, WindowOptions};
    for width in [680.0, 1100.0, 1440.0] {
        let handle = cx
            .open_window(
                WindowOptions {
                    window_bounds: Some(WindowBounds::Windowed(gpui::Bounds::centered(
                        None,
                        size(px(width), px(650.0)),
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
            })
            .unwrap();
        for provider in [
            Provider::Cdp,
            Provider::Vcenter,
            Provider::Esxi,
            Provider::Proxmox,
            Provider::JumpServer,
        ] {
            handle
                .update(cx, |app, _, cx| app.select_discovery_provider(provider, cx))
                .unwrap();
            cx.update_window(handle.into(), |_, window, cx| window.draw(cx).clear())
                .unwrap();
            handle
                .update(cx, |app, window, _| {
                    let panel = app.discovery_mut().unwrap();
                    if provider == Provider::JumpServer {
                        let state = panel.jumpserver.as_ref().unwrap();
                        for bounds in state.login_heading_bounds() {
                            assert!(
                                bounds.size.width >= px(180.0) && bounds.size.height <= px(64.0),
                                "JumpServer card heading wrapped or collapsed: {bounds:?}"
                            );
                        }
                        let bounds = state.login_code_bounds();
                        let viewport = window.viewport_size();
                        assert!(
                            bounds.size.width >= px(135.0)
                                && bounds.size.height >= px(34.0)
                                && bounds.right() <= viewport.width,
                            "the disabled login code must be laid out before any request: {bounds:?}"
                        );
                        if width >= 1000.0 {
                            assert!(bounds.bottom() <= viewport.height);
                            let [details, otp] = state.login_card_bounds();
                            assert!(details.size.width > px(340.0) && otp.size.width > px(260.0));
                            assert!(otp.left() >= details.right(), "cards should be side by side");
                            assert!(
                                details.top() == otp.top()
                                    && details.bottom() == otp.bottom(),
                                "JumpServer cards must match in height: {details:?}, {otp:?}"
                            );
                        }
                    } else {
                        for heading in &panel.connect_card_headings {
                            let bounds = heading.bounds();
                            assert!(
                                bounds.size.width >= px(180.0) && bounds.size.height <= px(64.0),
                                "Card heading wrapped or collapsed for {}: {bounds:?}",
                                provider.key()
                            );
                        }
                        let bounds = panel.connect_heading_bounds.bounds();
                        assert!(
                            bounds.size.width >= px(240.0)
                                && bounds.size.height >= px(25.0)
                                && bounds.size.height <= px(96.0),
                            "Connect heading collapsed for {}: {bounds:?}",
                            provider.key()
                        );
                    }
                })
                .unwrap();
        }
        super::cloud_discovery::verify_cloud_card_geometry(handle, cx, width);
        handle
            .update(cx, |_, window, _| window.remove_window())
            .unwrap();
    }
}

#[cfg(feature = "monitoring-acceptance")]
#[doc(hidden)]
pub fn verify_managed_discovery_panel(cx: &mut gpui::App) {
    use gpui::{size, WindowBounds, WindowOptions};
    let handle = cx
        .open_window(
            WindowOptions {
                window_bounds: Some(WindowBounds::Windowed(gpui::Bounds::centered(
                    None,
                    size(px(880.0), px(650.0)),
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
            app.open_command_palette(window, cx);
            app.command_palette
                .as_ref()
                .unwrap()
                .input
                .update(cx, |input, cx| {
                    input.set_value("Open Discovery", cx);
                });
        })
        .unwrap();
    cx.update_window(handle.into(), |_, window, cx| {
        window.draw(cx).clear();
        assert!(window.dispatch_keystroke(gpui::Keystroke::parse("enter").unwrap(), cx));
        window.draw(cx).clear();
    })
    .unwrap();
    let (initial_layout, preview_id) = handle
        .update(cx, |app, window, _| {
            let modal = app
                .infra_modal
                .as_ref()
                .expect("Infrastructure page opened");
            assert_eq!(modal.active_tab, InfraModalTab::Managed);
            assert!(
                modal.cloud.is_none(),
                "Discovery must not load the Providers tab"
            );
            window.focus(&modal.tab_focus[InfraModalTab::Managed.index()]);
            (modal.layout.bounds(), modal.managed.as_ref().unwrap().id)
        })
        .unwrap();
    for (key, expected) in [
        ("right", InfraModalTab::Providers),
        ("right", InfraModalTab::Ansible),
        ("home", InfraModalTab::Managed),
    ] {
        cx.update_window(handle.into(), |_, window, cx| {
            window.draw(cx).clear();
            window.dispatch_keystroke(gpui::Keystroke::parse(key).unwrap(), cx);
            window.draw(cx).clear();
        })
        .unwrap();
        handle
            .update(cx, |app, window, cx| {
                let modal = app.infra_modal.as_ref().unwrap();
                assert_eq!(app.page, Some("Integrations"));
                assert_eq!(modal.active_tab, expected);
                assert_eq!(modal.layout.bounds().size, initial_layout.size);
                assert_eq!(modal.managed.as_ref().unwrap().id, preview_id);
                assert!(
                    modal.cloud.is_none(),
                    "Cloud cards must not open a source automatically"
                );
                if expected == InfraModalTab::Providers {
                    super::cloud_discovery::exercise_cloud_preview(app, cx);
                    let modal = app.infra_modal.as_ref().unwrap();
                    window.focus(&modal.tab_focus[InfraModalTab::Providers.index()]);
                }
            })
            .unwrap();
    }
    handle
        .update(cx, |app, window, cx| {
            app.select_discovery_provider(Provider::Proxmox, cx);
            let panel = app.discovery_mut().unwrap();
            assert!(panel.proxmox_auth == SignInMethod::Password);
            assert!(panel.proxmox_challenge.is_none());
            assert!(panel.unverified_management_endpoint.is_none());
            panel.proxmox_auth_focus[0].focus(window);
        })
        .unwrap();
    cx.update_window(handle.into(), |_, window, cx| {
        window.draw(cx).clear();
        window.dispatch_keystroke(gpui::Keystroke::parse("right").unwrap(), cx);
        window.draw(cx).clear();
    })
    .unwrap();
    handle
        .update(cx, |app, _, cx| {
            let panel = app.discovery_mut().unwrap();
            assert!(panel.proxmox_auth == SignInMethod::ApiToken);
            panel.reset_preview(cx);
            panel.source_selected = false;
            cx.notify();
        })
        .unwrap();
    handle
        .update(cx, |app, window, _| {
            let panel = app.discovery_mut().unwrap();
            panel.source_focus[0].focus(window);
        })
        .unwrap();
    cx.update_window(handle.into(), |_, window, cx| {
        window.draw(cx).clear();
        window.dispatch_keystroke(gpui::Keystroke::parse("enter").unwrap(), cx);
        window.draw(cx).clear();
    })
    .unwrap();
    handle
        .update(cx, |app, _, _| {
            let panel = app.discovery_mut().unwrap();
            assert!(panel.source_selected && panel.provider == Provider::Cdp);
        })
        .unwrap();
    handle
        .update(cx, |app, window, _| {
            app.identities = [(101, "Core network"), (102, "Branch network")]
                .into_iter()
                .chain((103..143).map(|id| (id, "Other network")))
                .map(|(id, name)| SavedIdentity {
                    id,
                    name: name.into(),
                    username: "fixture".into(),
                    auth_method: shellumi_core::AuthMethod::Password,
                    password_secret_ref: None,
                    key_path: None,
                    passphrase_secret_ref: None,
                    certificate_path: None,
                    tags: Vec::new(),
                    comment: None,
                    created_at: String::new(),
                    updated_at: String::new(),
                })
                .collect();
            app.discovery_mut().unwrap().identity_trigger_focus[0].focus(window);
        })
        .unwrap();
    cx.update_window(handle.into(), |_, window, cx| {
        window.draw(cx).clear();
        window.dispatch_keystroke(gpui::Keystroke::parse("down").unwrap(), cx);
        window.draw(cx).clear();
    })
    .unwrap();
    handle
        .update(cx, |app, window, cx| {
            let panel = app.discovery_mut().unwrap();
            assert_eq!(panel.identity_picker, Some((false, None)));
            let create = panel.create_identity_bounds.bounds();
            let results = panel.identity_menu_scroll.bounds();
            assert!(create.size.height > px(16.0) && create.top() >= results.bottom());
            assert!(create.bottom() <= window.viewport_size().height);
            panel
                .identity_search
                .update(cx, |input, cx| input.set_value("core", cx));
        })
        .unwrap();
    for key in ["down", "enter"] {
        cx.update_window(handle.into(), |_, window, cx| {
            window.draw(cx).clear();
            window.dispatch_keystroke(gpui::Keystroke::parse(key).unwrap(), cx);
            window.draw(cx).clear();
        })
        .unwrap();
    }
    handle
        .update(cx, |app, _, _| {
            let panel = app.discovery_mut().unwrap();
            assert_eq!(panel.ssh_identity, Some(101));
            assert!(panel.identity_picker.is_none());
        })
        .unwrap();
    handle
        .update(cx, |app, _, cx| {
            assert_eq!(app.page, Some("Integrations"));
            assert!(app.active_tab_idx.is_none());
            assert!(app.infra_modal.as_ref().unwrap().layout.bounds().size.width > px(300.0));
            assert!(matches!(
                app.infra_modal.as_ref().map(|modal| modal.active_tab),
                Some(InfraModalTab::Managed)
            ));
            let panel = app
                .discovery_mut()
                .expect("Discovery tab has vault-scoped state");
            panel.provider = Provider::Cdp;
            panel.source_expanded = false;
            for index in 0..7 {
                let ip = if index == 6 { "" } else { "192.0.2.10" };
                let address = cx.new(|cx| TextInput::new(cx, ip, "IP"));
                panel.rows.push(Row::new(
                    VmCandidate {
                        stable_id: format!("switch-fixture-{index}"),
                        name: format!("Test switch {index}"),
                        host: None,
                        addresses: if index == 0 {
                            (10..=137)
                                .map(|end| IpAddr::from([192, 0, 2, end]))
                                .collect()
                        } else {
                            ip.parse().into_iter().collect()
                        },
                        os_icon: Some("os_cisco_ios".into()),
                    },
                    address,
                ));
            }
            panel
                .group
                .update(cx, |field, cx| field.set_value("Lab inventory", cx));
            cx.notify();
        })
        .unwrap();
    cx.update_window(handle.into(), |_, window, cx| window.draw(cx).clear())
        .unwrap();
    handle
        .update(cx, |app, window, cx| {
            let address = app.discovery_mut().unwrap().rows[0].address.clone();
            address.focus_handle(cx).focus(window);
        })
        .unwrap();
    cx.update_window(handle.into(), |_, window, cx| {
        for key in ["up", "enter", "down", "escape"] {
            window.draw(cx).clear();
            window.dispatch_keystroke(gpui::Keystroke::parse(key).unwrap(), cx);
        }
        window.draw(cx).clear();
    })
    .unwrap();
    handle
        .update(cx, |app, window, cx| {
            let panel = app.discovery_mut().unwrap();
            assert_eq!(panel.rows[0].address.read(cx).value(), "192.0.2.137");
            assert!(panel.address_picker.is_none());
            let viewport = window.viewport_size().height;
            let footer = app.discovery_mut().unwrap().import_footer_bounds.bounds();
            assert!(footer.size.height > px(16.0));
            assert!(
                footer.bottom() <= viewport && viewport - footer.bottom() < px(112.0),
                "import footer must remain on screen"
            );
            app.discovery_mut()
                .unwrap()
                .filter
                .update(cx, |input, cx| input.set_value("switch 1", cx));
            app.set_bulk_discovery_selection(true, cx);
            let panel = app.discovery_mut().unwrap();
            assert_eq!(panel.rows.iter().filter(|row| row.ssh).count(), 1);
            assert!(panel.rows[1].ssh);
            panel
                .filter
                .update(cx, |input, cx| input.set_value("cisco ios", cx));
            app.set_bulk_discovery_selection(true, cx);
            let panel = app.discovery_mut().unwrap();
            assert_eq!(panel.rows.iter().filter(|row| row.ssh).count(), 6);
            assert!(!panel.rows[6].ssh);
            app.import_managed_preview(cx);
            assert_eq!(
                app.discovery_mut().unwrap().issue.as_deref(),
                Some("Unlock the active vault before importing profiles.")
            );
        })
        .unwrap();
    handle
        .update(cx, |app, window, cx| {
            app.drive_consent = Some((app.active_vault_id.clone(), true));
            let panel = app.discovery_mut().unwrap();
            let id = panel.id;
            panel.identity_picker = Some((false, None));
            app.apply_discovery_identity_choice(id, false, IdentityChoice::Create, window, cx);
            let draft = app
                .discovery_mut()
                .unwrap()
                .identity_draft
                .as_ref()
                .unwrap();
            draft
                .name
                .update(cx, |field, cx| field.set_value("Preview identity", cx));
            draft
                .username
                .update(cx, |field, cx| field.set_value("fixture", cx));
            draft
                .password
                .update(cx, |field, cx| field.set_value("fixture-only", cx));
            app.save_discovery_identity(cx);
            assert_eq!(
                app.discovery_mut().unwrap().issue.as_deref(),
                Some("Unlock the active vault before creating an identity."),
                "ordinary Drive consent must not veto a personal identity"
            );
            app.discovery_mut().unwrap().issue = Some("A long fixture error ".repeat(40));
            cx.notify();
        })
        .unwrap();
    cx.update_window(handle.into(), |_, window, cx| window.draw(cx).clear())
        .unwrap();
    handle
        .update(cx, |app, window, cx| {
            let panel = app.discovery_mut().unwrap();
            let actions = panel.identity_actions_bounds.bounds();
            let footer = panel.import_footer_bounds.bounds();
            assert!(
                actions.size.height >= px(22.0) && actions.bottom() < footer.top(),
                "identity Save and Cancel must be above the import footer even with an error"
            );
            assert!(footer.bottom() <= window.viewport_size().height);
            app.dismiss_discovery_error(cx);
            let panel = app.discovery_mut().unwrap();
            assert!(panel.issue.is_none());
            assert!(
                panel.identity_draft.is_some(),
                "dismiss must not discard the credential form"
            );
            panel.identity_draft = None;
            app.drive_consent = None;
            cx.notify();
        })
        .unwrap();
    handle
        .update(cx, |app, _, cx| {
            let panel = app.discovery_mut().unwrap();
            panel.provider = Provider::Vcenter;
            panel.reset_preview(cx);
            panel.source_expanded = false;
            for index in 0..MAX_PREVIEW_ROWS {
                let mut addresses = Vec::new();
                if index != 1 {
                    addresses.push(IpAddr::from([192, 0, 2, 10]));
                }
                if matches!(index, 10 | 900) {
                    addresses.push(IpAddr::from([192, 0, 2, 20]));
                }
                let initial = if addresses.len() == 1 || index == 900 {
                    "192.0.2.10"
                } else {
                    ""
                };
                let address = cx.new(|cx| TextInput::new(cx, initial, "IP"));
                panel.rows.push(Row::new(
                    VmCandidate {
                        stable_id: format!("vm-fixture-{index}"),
                        name: format!("Virtual machine {index}"),
                        host: None,
                        addresses,
                        os_icon: Some(
                            if index == 900 {
                                "os_windows"
                            } else {
                                "os_ubuntu"
                            }
                            .into(),
                        ),
                    },
                    address,
                ));
            }
            assert!(!panel.rows[10].offers_rdp(Provider::Vcenter));
            assert!(panel.rows[10].offers_ssh(Provider::Vcenter));
            assert!(panel.rows[900].offers_rdp(Provider::Vcenter));
            assert!(!panel.rows[900].offers_ssh(Provider::Vcenter));
            panel.rows[900].ssh = true;
            assert_eq!(
                panel.rows[900].selected_protocols(Provider::Vcenter),
                (false, false)
            );
            panel.rows[900].ssh = false;
            let unknown = Row::new(
                VmCandidate {
                    stable_id: "undetected".into(),
                    name: "Undetected".into(),
                    host: None,
                    addresses: Vec::new(),
                    os_icon: None,
                },
                panel.rows[0].address.clone(),
            );
            assert!(unknown.offers_ssh(Provider::Vcenter) && unknown.offers_rdp(Provider::Vcenter));
            assert_eq!(panel.visible_rows(cx).len(), MAX_PREVIEW_ROWS);
            panel.only_addressed = true;
            assert_eq!(panel.visible_rows(cx).len(), MAX_PREVIEW_ROWS - 1);
            panel.only_multiple_ips = true;
            assert_eq!(panel.visible_rows(cx), [10, 900]);
            panel.only_multiple_ips = false;
            app.set_bulk_discovery_selection(true, cx);
            let panel = app.discovery_mut().unwrap();
            assert_eq!(
                panel.rows.iter().filter(|row| row.ssh).count(),
                MAX_PREVIEW_ROWS - 3
            );
            assert!(!panel.rows[1].ssh && !panel.rows[10].ssh);
            assert!(panel.rows[900].rdp && !panel.rows[900].ssh);
            panel.only_multiple_ips = true;
            app.set_bulk_discovery_selection(false, cx);
            let panel = app.discovery_mut().unwrap();
            assert!(panel.rows.iter().all(|row| !row.ssh && !row.rdp));
            app.set_bulk_discovery_selection(true, cx);
            let panel = app.discovery_mut().unwrap();
            assert_eq!(
                panel.rows.iter().filter(|row| row.ssh || row.rdp).count(),
                1
            );
            assert!(panel.rows[900].rdp);
            panel.only_multiple_ips = false;
            panel.rendered_result_rows.set(0);
            cx.notify();
        })
        .unwrap();
    cx.update_window(handle.into(), |_, window, cx| window.draw(cx).clear())
        .unwrap();
    handle
        .update(cx, |app, _window, cx| {
            let panel = app.discovery_mut().unwrap();
            let rendered = panel.rendered_result_rows.get();
            assert!(
                rendered > 0 && rendered < 64,
                "large list rendered {rendered} rows"
            );
            assert!(panel.results_scroll.is_scrollable());
            let header = panel.result_header_bounds.bounds();
            let footer = panel.import_footer_bounds.bounds();
            assert!(
                header.size.height > px(16.0) && header.bottom() < footer.top(),
                "the review column header must remain visible above the pinned import footer"
            );
            panel.jump_to_multiple_ip_row(true, cx);
            assert_eq!(panel.ip_jump, Some(10));
            panel.jump_to_multiple_ip_row(true, cx);
            assert_eq!(panel.ip_jump, Some(900));
            cx.notify();
        })
        .unwrap();
    cx.update_window(handle.into(), |_, window, cx| window.draw(cx).clear())
        .unwrap();
    handle
        .update(cx, |app, window, _| {
            let panel = app.discovery_mut().unwrap();
            let offset = panel.results_scroll.0.borrow().base_handle.offset().y;
            assert!(
                offset < px(-40_000.),
                "jump did not scroll towards VM 900: {offset:?}"
            );
            let viewport = window.viewport_size().height;
            let footer = panel.import_footer_bounds.bounds();
            let header = panel.result_header_bounds.bounds();
            assert!(
                header.top() >= px(0.0) && header.bottom() < footer.top(),
                "scrolling to a distant VM must not scroll off the column header"
            );
            assert!(
                footer.bottom() <= viewport && viewport - footer.bottom() < px(22.0),
                "empty notice lane must not leave a bottom gap"
            );
            app.vault_load_generation = app.vault_load_generation.wrapping_add(1);
            assert!(
                app.discovery_mut().is_none(),
                "old preview is not usable in a new vault generation"
            );
            window.remove_window();
        })
        .unwrap();
    jumpserver::verify_jumpserver_geometry(cx);
}

#[cfg(test)]
mod tests {
    use super::{
        create_discovery_identity, discovery_import_limitation, reviewed_ip, vmware_target,
        DiscoveryTarget, HostStore, Provider, SecretString, VaultScope,
    };

    #[tokio::test]
    async fn personal_discovery_identity_uses_encrypted_vault_storage() {
        let dir = tempfile::tempdir().unwrap();
        let db = dir.path().join("discovery-identity.db");
        let path = db.to_str().unwrap();
        let key = shellumi_core::VaultKey::generate().unwrap();
        let scope = VaultScope::new(shellumi_storage::LEGACY_LOCAL_VAULT_ID, 1);
        drop(HostStore::open_with_key(path, Some(&key)).await.unwrap());
        let id = create_discovery_identity(
            path,
            &scope,
            &key,
            "VM login".into(),
            "fixture".into(),
            SecretString::new("fixture-only".into()),
        )
        .await
        .unwrap();
        let store = HostStore::open_with_key(path, Some(&key)).await.unwrap();
        assert!(!store.is_vault_sync_enabled(&scope.vault_id).await.unwrap());
        let identity = store.get_identity(id).await.unwrap().unwrap();
        assert_eq!(
            identity.password_secret_ref.as_deref(),
            Some(shellumi_storage::VAULT_IDENTITY_PASSWORD_MARKER)
        );
        assert_eq!(
            store
                .resolve_active_identity_password(id, "fixture", Some(&key))
                .await
                .unwrap()
                .expose_secret(),
            "fixture-only"
        );
        assert!(discovery_import_limitation(true)
            .unwrap()
            .contains("Server"));
        assert_eq!(discovery_import_limitation(false), None);
    }

    #[test]
    fn proxmox_tls_exception_is_only_for_the_exact_reviewed_source() {
        use super::{proxmox_verification, CertificateVerification};
        let source = "https://pve.example:8006";
        let reviewed = (Provider::Proxmox, source.to_string());
        assert!(
            proxmox_verification(Provider::Proxmox, source, Some(&reviewed))
                == CertificateVerification::SkipForAttempt
        );
        for (provider, endpoint, approval) in [
            (Provider::Proxmox, source, None),
            (
                Provider::Proxmox,
                "https://pve.example:443",
                Some(&reviewed),
            ),
            (
                Provider::Proxmox,
                "https://another.example:8006",
                Some(&reviewed),
            ),
            (Provider::Vcenter, source, Some(&reviewed)),
        ] {
            assert!(
                proxmox_verification(provider, endpoint, approval)
                    == CertificateVerification::Required
            );
        }
        assert!(!vmware_target(Provider::Vcenter, source, Some(&reviewed))
            .skips_certificate_verification());
    }

    #[test]
    fn vmware_tls_exception_applies_only_to_reviewed_endpoint_and_provider() {
        let endpoint = "https://vmware.example";
        for (provider, verified, unverified, other) in [
            (
                Provider::Vcenter,
                DiscoveryTarget::Vcenter,
                DiscoveryTarget::VcenterWithoutCertificateVerification,
                Provider::Esxi,
            ),
            (
                Provider::Esxi,
                DiscoveryTarget::Esxi,
                DiscoveryTarget::EsxiWithoutCertificateVerification,
                Provider::Vcenter,
            ),
        ] {
            let reviewed = (provider, endpoint.to_owned());
            assert_eq!(vmware_target(provider, endpoint, None), verified);
            assert_eq!(
                vmware_target(provider, endpoint, Some(&reviewed)),
                unverified
            );
            assert_eq!(
                vmware_target(provider, "https://other.example", Some(&reviewed)),
                verified
            );
            assert!(
                !vmware_target(other, endpoint, Some(&reviewed)).skips_certificate_verification()
            );
            for unrelated in [Provider::Cdp, Provider::Proxmox] {
                assert!(!vmware_target(
                    unrelated,
                    endpoint,
                    Some(&(unrelated, endpoint.to_owned()))
                )
                .skips_certificate_verification());
            }
            let insecure = "http://vmware.example";
            assert_eq!(
                vmware_target(provider, insecure, Some(&(provider, insecure.to_owned()))),
                verified
            );
        }
    }

    #[test]
    fn managed_discovery_accepts_reviewed_addresses_but_not_ssh_options_or_local_targets() {
        assert!(reviewed_ip("192.0.2.19").is_some());
        assert!(reviewed_ip("2001:db8::19").is_some());
        for value in [
            "-oProxyCommand=example",
            "::ffff:127.0.0.1",
            "fe80::a",
            "224.1.1.1",
            "192.0.2.9\nfoo",
        ] {
            assert!(reviewed_ip(value).is_none());
        }
    }
}
