//! Scoped read-only vSphere Web Services inventory for one HTTPS origin.
use super::managed_discovery::{provider_os_icon, VmCandidate};
use reqwest::header::{HeaderMap, HeaderValue, CONTENT_TYPE, COOKIE, SET_COOKIE};
use roxmltree::{Document, Node};
use std::collections::{BTreeMap, BTreeSet};
use std::net::IpAddr;
use std::time::Duration;
use url::Url;
use uuid::Uuid;
use zeroize::Zeroizing;

const CONNECT_FAILED: &str = "Could not connect to vSphere over HTTPS.";
const SOAP: &str = "http://schemas.xmlsoap.org/soap/envelope/";
const VIM: &str = "urn:vim25";
const MALFORMED: &str = "vSphere returned an unexpected inventory response.";
const XML_LIMIT: &str = "The vSphere response exceeded the XML complexity limit.";
const OBJECT_LIMIT: &str =
    "vSphere inventory exceeded 5,000 objects. Use an account scoped to a smaller inventory.";
const PAGE_LIMIT: &str =
    "vSphere inventory exceeded 200 pages. Use an account scoped to a smaller inventory.";
const BODY_LIMIT: usize = 2 * 1024 * 1024;
// A single guest.net property can contain extensive NIC and address metadata.
// Request smaller pages without reducing the total supported inventory size.
const PAGE_SIZE: usize = 50;
const MAX_PAGES: usize = 200;
const MAX_OBJECTS: usize = 5_000;
const MAX_GUEST_ADDRESSES: usize = 128;

/// Select both the expected vSphere API kind and the HTTPS trust policy.
/// Certificate exceptions are available only for user-directed VMware attempts.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum DiscoveryTarget {
    Esxi,
    EsxiWithoutCertificateVerification,
    Vcenter,
    VcenterWithoutCertificateVerification,
}

impl DiscoveryTarget {
    fn is_vcenter(self) -> bool {
        matches!(
            self,
            Self::Vcenter | Self::VcenterWithoutCertificateVerification
        )
    }

    pub fn skips_certificate_verification(self) -> bool {
        matches!(
            self,
            Self::EsxiWithoutCertificateVerification | Self::VcenterWithoutCertificateVerification
        )
    }
}

fn sdk_url(endpoint: &str) -> Result<Url, &'static str> {
    let bad = "Enter a vSphere HTTPS origin or its /sdk URL, without credentials.";
    let mut url = Url::parse(endpoint.trim()).map_err(|_| bad)?;
    if url.scheme() != "https"
        || !url.has_host()
        || !url.username().is_empty()
        || url.password().is_some()
        || url.query().is_some()
        || url.fragment().is_some()
        || !matches!(url.path(), "/" | "/sdk" | "/sdk/")
    {
        return Err(bad);
    }
    url.set_path("/sdk");
    Ok(url)
}

fn escape_xml(value: &str) -> Zeroizing<String> {
    let mut result = Zeroizing::new(String::with_capacity(value.len()));
    for c in value.chars() {
        match c {
            '&' => result.push_str("&amp;"),
            '<' => result.push_str("&lt;"),
            '>' => result.push_str("&gt;"),
            _ => result.push(c),
        }
    }
    result
}

fn envelope(operation: &'static str, arguments: &str) -> String {
    format!(
        r#"<soap:Envelope xmlns:soap="{SOAP}" xmlns:xsi="http://www.w3.org/2001/XMLSchema-instance" xmlns:vim="{VIM}"><soap:Body><{operation} xmlns="{VIM}">{arguments}</{operation}></soap:Body></soap:Envelope>"#
    )
}

fn session_cookie(headers: &HeaderMap) -> Result<HeaderValue, &'static str> {
    let mut cookie = None;
    for value in headers.get_all(SET_COOKIE) {
        let Ok(value) = value.to_str() else { continue };
        let Some(pair) = value.split(';').next().map(str::trim) else {
            continue;
        };
        let Some(raw) = pair.strip_prefix("vmware_soap_session=") else {
            continue;
        };
        let token = raw
            .strip_prefix('"')
            .and_then(|v| v.strip_suffix('"'))
            .unwrap_or(raw);
        if cookie.is_some()
            || token.is_empty()
            || token.len() > 4096
            || !token
                .bytes()
                .all(|b| b.is_ascii_graphic() && !matches!(b, b'"' | b',' | b';' | b'\\'))
        {
            return Err(MALFORMED);
        }
        let mut header = HeaderValue::from_str(pair).map_err(|_| MALFORMED)?;
        header.set_sensitive(true);
        cookie = Some(header);
    }
    cookie.ok_or("vSphere did not return an authenticated session.")
}

// Only fixed stage names and messages are exposed; response XML, URLs, and
// cookies can contain confidential data and must not be copied to logs.
fn unexpected_response_at(operation: &str, error: &'static str) -> &'static str {
    if error != MALFORMED {
        return error;
    }
    match operation {
        "RetrieveServiceContent" => {
            "vSphere returned an unexpected service discovery response (RetrieveServiceContent)."
        }
        "Login" => "vSphere returned an unexpected login response (Login).",
        "CreateContainerView" => {
            "vSphere returned an unexpected inventory view reference (CreateContainerView)."
        }
        "RetrievePropertiesEx" => {
            "vSphere returned an unexpected first inventory page (RetrievePropertiesEx)."
        }
        "ContinueRetrievePropertiesEx" => {
            "vSphere returned an unexpected next inventory page (ContinueRetrievePropertiesEx)."
        }
        _ => MALFORMED,
    }
}

fn rejected_request_at(operation: &str) -> &'static str {
    match operation {
        "RetrieveServiceContent" => "vSphere rejected service discovery (RetrieveServiceContent). Check that the address is the management HTTPS endpoint.",
        "Login" => "vSphere rejected the management login (Login).",
        "CreateContainerView" => "vSphere rejected the inventory view (CreateContainerView). Check the account's inventory permissions.",
        "RetrievePropertiesEx" => "vSphere rejected the first inventory request (RetrievePropertiesEx). Check the account's inventory permissions.",
        "ContinueRetrievePropertiesEx" => "vSphere rejected the next inventory request (ContinueRetrievePropertiesEx).",
        _ => "vSphere rejected the inventory request.",
    }
}

fn oversized_response_at(operation: &'static str) -> &'static str {
    tracing::debug!(
        operation,
        limit_bytes = BODY_LIMIT,
        "vSphere response too large"
    );
    match operation {
        "RetrievePropertiesEx" => {
            "The first vSphere inventory page exceeded 2 MiB (RetrievePropertiesEx)."
        }
        "ContinueRetrievePropertiesEx" => {
            "A later vSphere inventory page exceeded 2 MiB (ContinueRetrievePropertiesEx)."
        }
        _ => "A vSphere management response exceeded 2 MiB.",
    }
}

async fn call(
    client: &reqwest::Client,
    url: &Url,
    cookie: Option<&HeaderValue>,
    operation: &'static str,
    arguments: &str,
) -> Result<(HeaderMap, String), &'static str> {
    let mut request = client
        .post(url.clone())
        .header(CONTENT_TYPE, "text/xml; charset=utf-8")
        .header("SOAPAction", "\"urn:vim25/6.5\"")
        .body(envelope(operation, arguments));
    if let Some(cookie) = cookie {
        request = request.header(COOKIE, cookie.clone());
    }
    let mut response = request
        .send()
        .await
        .map_err(|error| {
            tracing::warn!(operation, timeout = error.is_timeout(), connect = error.is_connect(), "vSphere HTTPS transport failed");
            if error.is_timeout() {
                "The vSphere HTTPS request timed out. Check server availability and network access."
            } else if error.is_connect() {
                CONNECT_FAILED
            } else {
                "The vSphere HTTPS connection failed during the SOAP request. Check the management endpoint and server logs."
            }
        })?;
    if !response.status().is_success() {
        tracing::debug!(
            operation,
            status = response.status().as_u16(),
            "vSphere rejected a request"
        );
        return Err(rejected_request_at(operation));
    }
    if response
        .content_length()
        .is_some_and(|len| len > BODY_LIMIT as u64)
    {
        return Err(oversized_response_at(operation));
    }
    let mut bytes = Vec::new();
    while let Some(chunk) = response
        .chunk()
        .await
        .map_err(|_| unexpected_response_at(operation, MALFORMED))?
    {
        if chunk.len() > BODY_LIMIT - bytes.len() {
            return Err(oversized_response_at(operation));
        }
        bytes.extend_from_slice(&chunk);
    }
    Ok((
        response.headers().clone(),
        String::from_utf8(bytes).map_err(|_| unexpected_response_at(operation, MALFORMED))?,
    ))
}

fn xml(input: &str) -> Result<Document<'_>, &'static str> {
    Document::parse_with_options(
        input,
        roxmltree::ParsingOptions {
            allow_dtd: false,
            nodes_limit: 100_000,
        },
    )
    .map_err(|error| match error {
        roxmltree::Error::NodesLimitReached => XML_LIMIT,
        _ => MALFORMED,
    })
}

fn response<'a, 'i>(doc: &'a Document<'i>, operation: &str) -> Result<Node<'a, 'i>, &'static str> {
    let root = doc.root_element();
    if !root.has_tag_name((SOAP, "Envelope")) {
        return Err(MALFORMED);
    }
    let body = root
        .children()
        .find(|node| node.has_tag_name((SOAP, "Body")))
        .ok_or(MALFORMED)?;
    let name = format!("{operation}Response");
    let mut elements = body.children().filter(Node::is_element);
    let response = elements.next().ok_or(MALFORMED)?;
    if !response.has_tag_name((VIM, name.as_str())) || elements.next().is_some() {
        return Err(MALFORMED);
    }
    Ok(response)
}

fn kid<'a, 'i>(node: Node<'a, 'i>, name: &str) -> Option<Node<'a, 'i>> {
    node.children()
        .find(|child| child.has_tag_name((VIM, name)))
}

fn field<'a>(node: Node<'a, '_>, name: &str) -> Option<&'a str> {
    let child = kid(node, name)?;
    if child.children().any(|entry| entry.is_element()) {
        return None;
    }
    child.text().map(str::trim).filter(|v| !v.is_empty())
}

fn ordinary_reference(id: &str) -> bool {
    !id.is_empty()
        && id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b':'))
}

fn reference_value(id: &str, expected: &str) -> bool {
    if id.len() > 256 {
        return false;
    }
    if ordinary_reference(id) {
        return true;
    }
    // ContainerView is temporary and vSphere can qualify its ID with the
    // creating session, e.g. session[session-id]view-id. Admit this form only
    // for ContainerView and only with XML-safe characters in both components.
    expected == "ContainerView"
        && id
            .strip_prefix("session[")
            .and_then(|id| id.split_once(']'))
            .is_some_and(|(session, view)| ordinary_reference(session) && ordinary_reference(view))
}

fn ref_id(node: Node<'_, '_>, expected: &str) -> Option<String> {
    let id = node.text()?.trim();
    (node.attribute("type") == Some(expected)
        && !node.children().any(|entry| entry.is_element())
        && reference_value(id, expected))
    .then(|| id.into())
}

fn container_view_ref(input: &str) -> Result<String, &'static str> {
    let decode = || {
        let doc = xml(input)?;
        let response = response(&doc, "CreateContainerView")?;
        kid(response, "returnval")
            .and_then(|value| ref_id(value, "ContainerView"))
            .ok_or(MALFORMED)
    };
    decode().map_err(|error| unexpected_response_at("CreateContainerView", error))
}

struct Service {
    folder: String,
    collector: String,
    session: String,
    views: String,
    scope: String,
}

fn service(input: &str, endpoint: &Url, vcenter: bool) -> Result<Service, &'static str> {
    let doc = xml(input)?;
    let value = kid(response(&doc, "RetrieveServiceContent")?, "returnval").ok_or(MALFORMED)?;
    let about = kid(value, "about").ok_or(MALFORMED)?;
    let expected = if vcenter {
        "VirtualCenter"
    } else {
        "HostAgent"
    };
    if field(about, "apiType") != Some(expected) {
        return Err(
            "The selected provider does not match this vSphere endpoint (ESXi or vCenter).",
        );
    }
    let scope = field(about, "instanceUuid")
        .and_then(|id| Uuid::parse_str(id).ok())
        .filter(|id| !id.is_nil())
        .map_or_else(
            || endpoint.origin().ascii_serialization(),
            |id| id.to_string(),
        );
    let reference = |name, kind| {
        kid(value, name)
            .and_then(|node| ref_id(node, kind))
            .ok_or(MALFORMED)
    };
    Ok(Service {
        folder: reference("rootFolder", "Folder")?,
        collector: reference("propertyCollector", "PropertyCollector")?,
        session: reference("sessionManager", "SessionManager")?,
        views: reference("viewManager", "ViewManager")?,
        scope,
    })
}

fn property<'a, 'i>(object: Node<'a, 'i>, path: &str) -> Option<Node<'a, 'i>> {
    object
        .children()
        .filter(|node| node.has_tag_name((VIM, "propSet")))
        .find(|node| field(*node, "name") == Some(path))
        .and_then(|node| kid(node, "val"))
}

fn simple<'a>(object: Node<'a, '_>, path: &str) -> Option<&'a str> {
    let node = property(object, path)?;
    if node.children().any(|entry| entry.is_element()) {
        return None;
    }
    node.text().map(str::trim).filter(|s| !s.is_empty())
}

fn is_vcls_agent(object: Node<'_, '_>) -> bool {
    // Broadcom KB 370219 defines separate managedBy identifiers for external
    // and embedded vCLS. Request only this property, not all VM extraConfig.
    if let Some(managed_by) = property(object, "config.managedBy") {
        if let (Some(extension), Some(kind)) =
            (field(managed_by, "extensionKey"), field(managed_by, "type"))
        {
            return matches!(
                (extension, kind),
                ("com.vmware.vim.eam", "cluster-agent") | ("VirtualCenter", "vcls-entity")
            );
        }
    }
    // If vCenter omitted management metadata, recognize only the generated
    // vCLS-UUID form, not arbitrary workload names with the same prefix.
    simple(object, "name")
        .and_then(|name| name.strip_prefix("vCLS-"))
        .is_some_and(|suffix| suffix.len() == 36 && Uuid::parse_str(suffix).is_ok())
}

fn valid_name(name: &str) -> bool {
    name.len() <= 255 && !name.chars().any(|c| {
        c.is_control() || matches!(c, '\u{061c}' | '\u{200e}' | '\u{200f}' | '\u{202a}'..='\u{202e}' | '\u{2066}'..='\u{2069}')
    })
}

fn guest_address(raw: &str) -> Option<IpAddr> {
    let ip = raw.trim().parse::<IpAddr>().ok()?.to_canonical();
    let usable = match ip {
        IpAddr::V4(ip) => {
            !ip.is_loopback()
                && !ip.is_link_local()
                && !ip.is_multicast()
                && ip.octets()[0] != 0
                && ip.octets()[0] < 240
        }
        IpAddr::V6(ip) => {
            !ip.is_loopback()
                && !ip.is_unicast_link_local()
                && !ip.is_multicast()
                && !ip.is_unspecified()
        }
    };
    usable.then_some(ip)
}

fn guest_addresses(data: Node<'_, '_>) -> Vec<IpAddr> {
    let primary = simple(data, "guest.ipAddress").and_then(guest_address);
    let remaining = MAX_GUEST_ADDRESSES - usize::from(primary.is_some());
    let mut addresses = BTreeSet::new();
    let mut capped = false;
    if let Some(networks) = property(data, "guest.net") {
        for nic in networks
            .children()
            .filter(|node| node.has_tag_name((VIM, "GuestNicInfo")))
        {
            // Modern tools report nested IpAddress entries; older tools may
            // publish directly repeated, deprecated ipAddress strings.
            let modern = kid(nic, "ipConfig").into_iter().flat_map(|config| {
                config
                    .children()
                    .filter(|node| node.has_tag_name((VIM, "ipAddress")))
                    .filter_map(|entry| field(entry, "ipAddress"))
            });
            let legacy = nic
                .children()
                .filter(|node| node.has_tag_name((VIM, "ipAddress")))
                .filter_map(|entry| entry.text());
            for ip in modern
                .chain(legacy)
                .filter_map(guest_address)
                .filter(|ip| Some(*ip) != primary)
            {
                addresses.insert(ip);
                if addresses.len() > remaining {
                    addresses.pop_last();
                    capped = true;
                }
            }
        }
    }
    if capped {
        tracing::trace!(
            limit = MAX_GUEST_ADDRESSES,
            "Capped vSphere guest address hints"
        );
    }
    primary.into_iter().chain(addresses).collect()
}

struct Vm {
    stable_id: String,
    name: String,
    host: Option<String>,
    addresses: Vec<IpAddr>,
    os_icon: Option<String>,
}

#[derive(Default)]
struct Inventory {
    hosts: BTreeMap<String, String>,
    vms: Vec<Vm>,
    seen: BTreeSet<(String, String)>,
}

impl Inventory {
    fn parse_page(
        &mut self,
        input: &str,
        operation: &str,
        service: &Service,
        vcenter: bool,
    ) -> Result<Option<String>, &'static str> {
        let doc = xml(input)?;
        let result = response(&doc, operation)?;
        let Some(page) = kid(result, "returnval") else {
            return if result.children().any(|node| node.is_element()) {
                Err(MALFORMED)
            } else {
                Ok(None)
            };
        };
        for data in page
            .children()
            .filter(|node| node.has_tag_name((VIM, "objects")))
        {
            let reference = kid(data, "obj").ok_or(MALFORMED)?;
            let kind = reference.attribute("type").ok_or(MALFORMED)?;
            if !matches!(kind, "VirtualMachine" | "HostSystem") {
                return Err(MALFORMED);
            }
            let id = ref_id(reference, kind).ok_or(MALFORMED)?;
            if self.seen.len() >= MAX_OBJECTS {
                return Err(OBJECT_LIMIT);
            }
            if !self.seen.insert((kind.to_string(), id.clone())) {
                return Err(MALFORMED);
            }
            if kind == "HostSystem" {
                self.hosts.insert(
                    id.clone(),
                    simple(data, "name")
                        .filter(|s| valid_name(s))
                        .unwrap_or(&id)
                        .into(),
                );
                continue;
            }
            // If config.template is unavailable, do not assume the object is an importable VM.
            if !matches!(simple(data, "config.template"), Some("false" | "0")) {
                continue;
            }
            if vcenter && is_vcls_agent(data) {
                tracing::trace!("Excluded vCenter cluster-services VM from discovery");
                continue;
            }
            let name = simple(data, "name")
                .filter(|s| valid_name(s))
                .unwrap_or(&id)
                .into();
            let vm_id = if vcenter {
                // config.instanceUuid is unique per vCenter, unlike a cloned BIOS UUID.
                simple(data, "config.instanceUuid")
                    .and_then(|s| Uuid::parse_str(s).ok())
                    .filter(|uuid| !uuid.is_nil())
                    .map_or_else(|| format!("mor:{id}"), |uuid| format!("uuid:{uuid}"))
            } else {
                // ESXi managed object IDs are independent of guest network addresses.
                format!("mor:{id}")
            };
            let tools_running = simple(data, "runtime.powerState") == Some("poweredOn")
                && matches!(
                    simple(data, "guest.toolsRunningStatus"),
                    Some("guestToolsRunning" | "guestToolsExecutingScripts")
                );
            let addresses = if tools_running {
                guest_addresses(data)
            } else {
                Vec::new()
            };
            // Prefer current guest-tools evidence; VM settings are a fallback
            // and do not imply a working login or an enabled guest service.
            let os_icon = tools_running
                .then(|| {
                    ["guest.guestFullName", "guest.guestId"]
                        .into_iter()
                        .find_map(|path| simple(data, path).and_then(provider_os_icon))
                })
                .flatten()
                .or_else(|| {
                    ["config.guestFullName", "config.guestId"]
                        .into_iter()
                        .find_map(|path| simple(data, path).and_then(provider_os_icon))
                })
                .map(str::to_owned);
            self.vms.push(Vm {
                stable_id: format!(
                    "{}:{}:{vm_id}",
                    if vcenter { "vcenter" } else { "esxi" },
                    service.scope
                ),
                name,
                host: property(data, "runtime.host").and_then(|node| ref_id(node, "HostSystem")),
                addresses,
                os_icon,
            });
        }
        let token = field(page, "token");
        if token.is_some_and(|t| t.len() > 4096 || t.chars().any(char::is_control))
            || (token.is_none() && kid(page, "token").is_some())
        {
            return Err(MALFORMED);
        }
        Ok(token.map(str::to_owned))
    }

    fn candidates(self, service: &Service, vcenter: bool) -> Vec<VmCandidate> {
        self.vms
            .into_iter()
            .map(|vm| {
                let host = vcenter.then(|| {
                    vm.host
                        .as_ref()
                        .and_then(|id| {
                            self.hosts
                                .get(id)
                                .map(|name| (format!("{}:{id}", service.scope), name.clone()))
                        })
                        .unwrap_or_else(|| {
                            (format!("{}:unassigned", service.scope), "Unassigned".into())
                        })
                });
                VmCandidate {
                    stable_id: vm.stable_id,
                    name: vm.name,
                    host,
                    addresses: vm.addresses,
                    os_icon: vm.os_icon,
                }
            })
            .collect()
    }
}

fn inventory_filter(service: &Service, view: &str) -> String {
    let mut vm = String::new();
    for path in [
        "name",
        "config.instanceUuid",
        "config.guestId",
        "config.guestFullName",
        "guest.guestId",
        "guest.guestFullName",
        "config.template",
        "config.managedBy",
        "runtime.host",
        "runtime.powerState",
        "guest.toolsRunningStatus",
        "guest.ipAddress",
        "guest.net",
    ] {
        vm.push_str("<pathSet>");
        vm.push_str(path);
        vm.push_str("</pathSet>");
    }
    format!(
        r#"<_this type="PropertyCollector">{}</_this><specSet><propSet><type>VirtualMachine</type><all>false</all>{vm}</propSet><propSet><type>HostSystem</type><all>false</all><pathSet>name</pathSet></propSet><objectSet><obj type="ContainerView">{view}</obj><skip>true</skip><selectSet xsi:type="vim:TraversalSpec"><name>discoverView</name><type>ContainerView</type><path>view</path><skip>false</skip></selectSet></objectSet></specSet><options><maxObjects>{PAGE_SIZE}</maxObjects></options>"#,
        service.collector
    )
}

async fn collect(
    client: &reqwest::Client,
    url: &Url,
    cookie: &HeaderValue,
    service: &Service,
    view: &str,
    vcenter: bool,
) -> Result<Vec<VmCandidate>, &'static str> {
    let mut inventory = Inventory::default();
    let mut operation = "RetrievePropertiesEx";
    let mut arguments = inventory_filter(service, view);
    let mut seen = BTreeSet::new();
    for _ in 0..MAX_PAGES {
        let (_, body) = call(client, url, Some(cookie), operation, &arguments).await?;
        let Some(token) = inventory
            .parse_page(&body, operation, service, vcenter)
            .map_err(|error| unexpected_response_at(operation, error))?
        else {
            let mut ids = BTreeSet::new();
            if inventory
                .vms
                .iter()
                .any(|vm| !ids.insert(vm.stable_id.as_str()))
            {
                return Err(unexpected_response_at(operation, MALFORMED));
            }
            return Ok(inventory.candidates(service, vcenter));
        };
        if !seen.insert(token.clone()) {
            return Err(unexpected_response_at(operation, MALFORMED));
        }
        operation = "ContinueRetrievePropertiesEx";
        arguments = format!(
            r#"<_this type="PropertyCollector">{}</_this><token>{}</token>"#,
            service.collector,
            escape_xml(&token).as_str()
        );
    }
    Err(PAGE_LIMIT)
}

async fn discover_inner(
    endpoint: &str,
    username: &str,
    secret: &str,
    target: DiscoveryTarget,
) -> Result<Vec<VmCandidate>, &'static str> {
    let url = sdk_url(endpoint)?;
    let vcenter = target.is_vcenter();
    if username.trim().is_empty()
        || secret.is_empty()
        || username.len() > 1024
        || secret.len() > 4096
        || username.chars().chain(secret.chars()).any(char::is_control)
    {
        return Err("Enter valid vSphere management credentials.");
    }
    let skip_verification = target.skips_certificate_verification();
    if skip_verification {
        tracing::warn!(
            vcenter,
            "User enabled a one-attempt vSphere HTTPS certificate exception"
        );
    }
    let client = reqwest::Client::builder()
        .https_only(true)
        // Keep /sdk on HTTP/1.1 even when desktop dependencies enable HTTP/2.
        .http1_only()
        .danger_accept_invalid_certs(skip_verification)
        .no_proxy()
        .redirect(reqwest::redirect::Policy::none())
        .connect_timeout(Duration::from_secs(5))
        .timeout(Duration::from_secs(8))
        .build()
        .map_err(|_| "Could not initialize vSphere HTTPS.")?;
    let (_, body) = call(
        &client,
        &url,
        None,
        "RetrieveServiceContent",
        r#"<_this type="ServiceInstance">ServiceInstance</_this>"#,
    )
    .await?;
    let service = service(&body, &url, vcenter)
        .map_err(|error| unexpected_response_at("RetrieveServiceContent", error))?;
    let (headers, body) = {
        let user = escape_xml(username);
        let password = escape_xml(secret);
        let arguments = Zeroizing::new(format!(
            r#"<_this type="SessionManager">{}</_this><userName>{}</userName><password>{}</password>"#,
            service.session,
            user.as_str(),
            password.as_str()
        ));
        call(&client, &url, None, "Login", arguments.as_str()).await?
    };
    let cookie =
        session_cookie(&headers).map_err(|error| unexpected_response_at("Login", error))?;
    let result = async {
        let login = xml(&body).map_err(|error| unexpected_response_at("Login", error))?;
        response(&login, "Login").map_err(|error| unexpected_response_at("Login", error))?;
        let (_, view_body) = call(&client, &url, Some(&cookie), "CreateContainerView", &format!(r#"<_this type="ViewManager">{}</_this><container type="Folder">{}</container><type>VirtualMachine</type><type>HostSystem</type><recursive>true</recursive>"#, service.views, service.folder)).await?;
        let view = container_view_ref(&view_body)?;
        let rows = tokio::time::timeout(
            Duration::from_secs(40),
            collect(&client, &url, &cookie, &service, &view, vcenter),
        ).await.unwrap_or(Err("vSphere inventory discovery timed out."));
        if call(&client, &url, Some(&cookie), "DestroyView", &format!(r#"<_this type="ContainerView">{view}</_this>"#)).await.is_err() {
            tracing::debug!("Could not release the vSphere inventory view.");
        }
        rows
    }.await;
    if call(
        &client,
        &url,
        Some(&cookie),
        "Logout",
        &format!(
            r#"<_this type="SessionManager">{}</_this>"#,
            service.session
        ),
    )
    .await
    .is_err()
    {
        tracing::debug!("Could not close the temporary vSphere inventory session.");
    }
    result
}

/// Collect powered-on guest address hints and VM labels without contacting any guest
/// or mutating host configuration. Session/view state is temporary and cleaned up.
pub async fn discover(
    endpoint: &str,
    username: &str,
    secret: &str,
    target: DiscoveryTarget,
) -> Result<Vec<VmCandidate>, String> {
    let vcenter = target.is_vcenter();
    match discover_inner(endpoint, username, secret, target).await {
        Ok(rows) => {
            tracing::debug!(count = rows.len(), vcenter, "Collected vSphere inventory.");
            Ok(rows)
        }
        Err(error) => {
            let skipped = target.skips_certificate_verification();
            tracing::warn!(vcenter, skipped, error, "vSphere discovery failed.");
            let message = if skipped {
                format!("{error} Certificate verification was skipped for this attempt only.")
            } else if error == CONNECT_FAILED {
                format!("{error} Check the address, network access and server certificate.")
            } else {
                error.to_owned()
            };
            Err(message)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn vcenter_accepts_an_untrusted_sdk_only_for_the_reviewed_attempt() {
        use std::io::{BufRead, Read, Write};
        let (endpoint, server) =
            crate::infrastructure::discovery_tls_fixture::serve(|first, mut reader| {
                assert_eq!(first, "POST /sdk HTTP/1.1\r\n");
                let mut length = None;
                loop {
                    let mut line = String::new();
                    assert!(reader.read_line(&mut line).unwrap() > 0);
                    if line == "\r\n" {
                        break;
                    }
                    if let Some(value) = line.to_ascii_lowercase().strip_prefix("content-length:") {
                        length = Some(value.trim().parse::<usize>().unwrap());
                    }
                }
                let mut body = vec![0; length.unwrap()];
                reader.read_exact(&mut body).unwrap();
                assert!(String::from_utf8(body)
                    .unwrap()
                    .contains("RetrieveServiceContent"));
                let tls = reader.into_inner();
                tls.write_all(
                    b"HTTP/1.1 403 Forbidden\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
                )
                .unwrap();
                tls.flush().unwrap();
            });
        for target in [
            DiscoveryTarget::Vcenter,
            DiscoveryTarget::VcenterWithoutCertificateVerification,
            DiscoveryTarget::Vcenter,
        ] {
            let error = discover(&endpoint, "fixture", "fixture", target)
                .await
                .unwrap_err();
            if target.skips_certificate_verification() {
                assert!(
                    error.contains("RetrieveServiceContent") && error.contains("was skipped"),
                    "{error}"
                );
            } else {
                assert!(error.starts_with(CONNECT_FAILED), "{error}");
            }
        }
        server.join().unwrap();
    }

    #[test]
    fn certificate_verification_requires_an_explicit_mode_for_each_vmware_target() {
        assert!(!DiscoveryTarget::Esxi.is_vcenter());
        assert!(!DiscoveryTarget::Esxi.skips_certificate_verification());
        assert!(!DiscoveryTarget::EsxiWithoutCertificateVerification.is_vcenter());
        assert!(
            DiscoveryTarget::EsxiWithoutCertificateVerification.skips_certificate_verification()
        );
        assert!(DiscoveryTarget::Vcenter.is_vcenter());
        assert!(!DiscoveryTarget::Vcenter.skips_certificate_verification());
        assert!(DiscoveryTarget::VcenterWithoutCertificateVerification.is_vcenter());
        assert!(
            DiscoveryTarget::VcenterWithoutCertificateVerification.skips_certificate_verification()
        );
    }

    #[test]
    fn only_a_single_https_sdk_origin_is_accepted() {
        assert_eq!(
            sdk_url("https://vc.example.test:8443/sdk/")
                .unwrap()
                .as_str(),
            "https://vc.example.test:8443/sdk"
        );
        for bad in [
            "http://vm.example.test",
            "https://user:pass@vm.example.test",
            "https://vm.example.test/other",
            "https://vm.example.test/sdk?x=1",
        ] {
            assert!(sdk_url(bad).is_err());
        }
    }

    #[test]
    fn accepts_session_qualified_container_views_and_keeps_refs_xml_safe() {
        const VIEW: &str =
            "session[11111111-1111-4111-8111-111111111111]22222222-2222-4222-8222-222222222222";
        let endpoint = sdk_url("https://manager.example").unwrap();
        // Use an incoming SOAP fixture independent of the request builder.
        let view_body = format!(
            r#"<?xml version="1.0" encoding="UTF-8"?>
<soapenv:Envelope xmlns:soapenv="http://schemas.xmlsoap.org/soap/envelope/"><soapenv:Body>
<CreateContainerViewResponse xmlns="urn:vim25"><returnval type="ContainerView">{VIEW}</returnval></CreateContainerViewResponse>
</soapenv:Body></soapenv:Envelope>"#
        );
        for (api_type, is_vcenter) in [("HostAgent", false), ("VirtualCenter", true)] {
            let metadata = envelope(
                "RetrieveServiceContentResponse",
                &format!(
                    r#"<returnval><rootFolder type="Folder">group-d1</rootFolder><propertyCollector type="PropertyCollector">propertyCollector</propertyCollector><viewManager type="ViewManager">ViewManager</viewManager><sessionManager type="SessionManager">SessionManager</sessionManager><about><apiType>{api_type}</apiType></about></returnval>"#
                ),
            );
            let service = service(&metadata, &endpoint, is_vcenter).unwrap();
            let view = container_view_ref(&view_body).unwrap();
            assert_eq!(view, VIEW);
            let request = envelope("RetrievePropertiesEx", &inventory_filter(&service, &view));
            let doc = xml(&request).unwrap();
            let object = doc
                .descendants()
                .find(|node| node.has_tag_name((VIM, "obj")))
                .unwrap();
            assert_eq!(object.text(), Some(VIEW));
            assert_eq!(object.attribute("type"), Some("ContainerView"));
        }
        for invalid in [
            "session[]view-id",
            "session[session-id]",
            "session[session-id][nested]",
            "session[session-id]view&lt;img",
            "session[session-id]view&amp;data",
        ] {
            let rejected = view_body.replace(VIEW, invalid);
            assert_eq!(
                container_view_ref(&rejected).unwrap_err(),
                unexpected_response_at("CreateContainerView", MALFORMED),
            );
        }
        assert!(!reference_value(VIEW, "HostSystem"));
        assert_eq!(
            container_view_ref(&view_body.replace(VIEW, "view-1")).as_deref(),
            Ok("view-1")
        );
    }

    #[test]
    fn vsphere_errors_distinguish_safe_operation_names() {
        for operation in [
            "RetrieveServiceContent",
            "Login",
            "CreateContainerView",
            "RetrievePropertiesEx",
            "ContinueRetrievePropertiesEx",
        ] {
            assert!(unexpected_response_at(operation, MALFORMED).contains(operation));
            assert!(rejected_request_at(operation).contains(operation));
            assert_eq!(unexpected_response_at(operation, XML_LIMIT), XML_LIMIT);
            assert_eq!(
                unexpected_response_at(operation, OBJECT_LIMIT),
                OBJECT_LIMIT
            );
        }
        assert!(
            !unexpected_response_at("untrusted external text", MALFORMED).contains("untrusted")
        );
    }

    #[test]
    fn omits_external_and_embedded_vcls_but_keeps_workload_vms() {
        let service = Service {
            folder: "root".into(),
            collector: "collector".into(),
            session: "session".into(),
            views: "views".into(),
            scope: "vc".into(),
        };
        let vm = |id, name, metadata| {
            format!(
                r#"<objects><obj type="VirtualMachine">{id}</obj>
<propSet><name>config.template</name><val>false</val></propSet>
<propSet><name>name</name><val>{name}</val></propSet>{metadata}</objects>"#
            )
        };
        let managed_by = |extension, kind| {
            format!(
                r#"<propSet><name>config.managedBy</name><val xsi:type="vim:ManagedByInfo"><extensionKey>{extension}</extensionKey><type>{kind}</type></val></propSet>"#
            )
        };
        let external = managed_by("com.vmware.vim.eam", "cluster-agent");
        let embedded = managed_by("VirtualCenter", "vcls-entity");
        let other = managed_by("com.vmware.vim.eam", "other-agent");
        let body = envelope(
            "RetrievePropertiesExResponse",
            &format!(
                "<returnval>{}{}{}{}{}</returnval>",
                vm("vm-1", "renamed-external", external.as_str()),
                vm("vm-2", "renamed-embedded", embedded.as_str()),
                vm("vm-3", "vCLS-11111111-1111-4111-8111-111111111111", ""),
                vm("vm-4", "vCLS-workload", ""),
                vm(
                    "vm-5",
                    "vCLS-22222222-2222-4222-8222-222222222222",
                    other.as_str()
                ),
            ),
        );
        let mut inventory = Inventory::default();
        inventory
            .parse_page(&body, "RetrievePropertiesEx", &service, true)
            .unwrap();
        let names: Vec<_> = inventory
            .candidates(&service, true)
            .into_iter()
            .map(|vm| vm.name)
            .collect();
        assert_eq!(
            names,
            ["vCLS-workload", "vCLS-22222222-2222-4222-8222-222222222222"]
        );
        assert!(
            inventory_filter(&service, "view-1").contains("<pathSet>config.managedBy</pathSet>")
        );
    }

    #[test]
    fn groups_guests_by_runtime_host_without_using_it_as_identity() {
        let service = Service {
            folder: "root".into(),
            collector: "collector".into(),
            session: "session".into(),
            views: "views".into(),
            scope: "vc".into(),
        };
        let fixture = |host, addr, tools_status| {
            envelope(
                "RetrievePropertiesExResponse",
                &format!(
                    r#"<returnval><objects><obj type="HostSystem">{host}</obj><propSet><name>name</name><val>esxi.local</val></propSet></objects>
<objects><obj type="VirtualMachine">vm-11</obj>
<propSet><name>name</name><val>app</val></propSet>
<propSet><name>config.template</name><val>false</val></propSet>
<propSet><name>runtime.host</name><val type="HostSystem">{host}</val></propSet>
<propSet><name>runtime.powerState</name><val>poweredOn</val></propSet>
<propSet><name>guest.toolsRunningStatus</name><val>{tools_status}</val></propSet>
<propSet><name>guest.guestFullName</name><val>Ubuntu Linux (64-bit)</val></propSet>
<propSet><name>config.guestId</name><val>windows9Server64Guest</val></propSet>
<propSet><name>guest.ipAddress</name><val>{addr}</val></propSet>
<propSet><name>guest.net</name><val><GuestNicInfo><ipConfig><ipAddress><ipAddress>2001:db8::11</ipAddress></ipAddress></ipConfig><ipAddress>fe80::1</ipAddress></GuestNicInfo></val></propSet>
</objects><objects><obj type="VirtualMachine">vm-template</obj><propSet><name>config.template</name><val>true</val></propSet></objects></returnval>"#
                ),
            )
        };
        let parse = |host, address, tools_status| {
            let mut inventory = Inventory::default();
            inventory
                .parse_page(
                    &fixture(host, address, tools_status),
                    "RetrievePropertiesEx",
                    &service,
                    true,
                )
                .unwrap();
            let mut candidates = inventory.candidates(&service, true);
            assert_eq!(candidates.len(), 1);
            candidates.remove(0)
        };
        let one = parse("host-9", "192.0.2.11", "guestToolsRunning");
        let two = parse("host-10", "192.0.2.12", "guestToolsNotRunning");
        assert_eq!(one.os_icon.as_deref(), Some("os_ubuntu"));
        assert_eq!(two.os_icon.as_deref(), Some("os_windows_server"));
        assert!(two.addresses.is_empty());
        assert_eq!(one.stable_id, two.stable_id);
        assert_ne!(one.host, two.host);
        assert_eq!(one.host.unwrap().1, "esxi.local");
        assert_eq!(
            one.addresses,
            [
                "192.0.2.11".parse::<IpAddr>().unwrap(),
                "2001:db8::11".parse::<IpAddr>().unwrap()
            ]
        );
    }

    #[test]
    fn many_guest_addresses_do_not_abort_inventory_or_drop_the_primary() {
        let service = Service {
            folder: "root".into(),
            collector: "collector".into(),
            session: "session".into(),
            views: "views".into(),
            scope: "test".into(),
        };
        let extra = (1..=160)
            .rev()
            .map(|n| format!("<ipAddress>192.0.2.{n}</ipAddress>"))
            .collect::<Vec<_>>()
            .concat();
        let vm = |id, primary, extra| {
            format!(
                r#"<objects><obj type="VirtualMachine">{id}</obj>
<propSet><name>config.template</name><val>false</val></propSet>
<propSet><name>runtime.powerState</name><val>poweredOn</val></propSet>
<propSet><name>guest.toolsRunningStatus</name><val>guestToolsRunning</val></propSet>
<propSet><name>guest.ipAddress</name><val>{primary}</val></propSet>
<propSet><name>guest.net</name><val><GuestNicInfo>{extra}</GuestNicInfo></val></propSet>
</objects>"#
            )
        };
        let first = envelope(
            "RetrievePropertiesExResponse",
            &format!(
                "<returnval><token>next-page</token>{}</returnval>",
                vm("vm-many", "2001:db8::1", extra.as_str())
            ),
        );
        let second = envelope(
            "ContinueRetrievePropertiesExResponse",
            &format!(
                "<returnval>{}</returnval>",
                vm("vm-next", "192.0.2.200", "")
            ),
        );
        for vcenter in [false, true] {
            let mut inventory = Inventory::default();
            assert_eq!(
                inventory
                    .parse_page(&first, "RetrievePropertiesEx", &service, vcenter)
                    .unwrap()
                    .as_deref(),
                Some("next-page")
            );
            assert_eq!(
                inventory
                    .parse_page(&second, "ContinueRetrievePropertiesEx", &service, vcenter)
                    .unwrap(),
                None
            );
            let rows = inventory.candidates(&service, vcenter);
            assert_eq!(rows.len(), 2);
            assert_eq!(rows[0].addresses.len(), MAX_GUEST_ADDRESSES);
            assert_eq!(
                rows[0].addresses[0],
                "2001:db8::1".parse::<IpAddr>().unwrap()
            );
            assert_eq!(
                rows[0].addresses[127],
                "192.0.2.127".parse::<IpAddr>().unwrap()
            );
            assert_eq!(
                rows[1].addresses,
                ["192.0.2.200".parse::<IpAddr>().unwrap()]
            );
        }
    }

    #[test]
    fn asks_for_smaller_inventory_pages_and_names_response_limits() {
        let service = Service {
            folder: "root".into(),
            collector: "collector".into(),
            session: "session".into(),
            views: "views".into(),
            scope: "test".into(),
        };
        assert!(inventory_filter(&service, "view-1").contains("<maxObjects>50</maxObjects>"));
        assert!(oversized_response_at("RetrievePropertiesEx").contains("first"));
        assert!(oversized_response_at("ContinueRetrievePropertiesEx").contains("later"));
        let too_complex = format!("<root>{}</root>", "<n/>".repeat(100_000));
        assert_eq!(xml(&too_complex).unwrap_err(), XML_LIMIT);
    }

    #[test]
    fn only_the_vsphere_session_cookie_is_replayed() {
        let mut headers = HeaderMap::new();
        headers.append(SET_COOKIE, HeaderValue::from_static("noise=anything"));
        headers.append(
            SET_COOKIE,
            HeaderValue::from_static("vmware_soap_session=\"session-1\"; Path=/sdk; Secure"),
        );
        assert_eq!(
            session_cookie(&headers).unwrap(),
            "vmware_soap_session=\"session-1\""
        );
        headers.append(
            SET_COOKIE,
            HeaderValue::from_static("vmware_soap_session=session-2"),
        );
        assert!(session_cookie(&headers).is_err());
    }
}
