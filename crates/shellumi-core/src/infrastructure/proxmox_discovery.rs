//! Read-only inventory of QEMU guests from a single Proxmox management origin.

use super::managed_discovery::{provider_os_icon, VmCandidate};
use futures_util::{stream, StreamExt};
use reqwest::{
    header::{HeaderValue, AUTHORIZATION},
    redirect::Policy,
    Client, StatusCode,
};
use serde::{de::DeserializeOwned, Deserialize};
use std::net::IpAddr;
use std::time::Duration;
use url::Url;
use zeroize::Zeroizing;

const MAX_VMS: usize = 256;
const IN_FLIGHT: usize = 8;
const INVENTORY_LIMIT: usize = 2 * 1024 * 1024;
const INTERFACE_LIMIT: usize = 128 * 1024;
const OS_INFO_LIMIT: usize = 16 * 1024;
const GUEST_READ_BUDGET: Duration = Duration::from_secs(30);

#[derive(Deserialize)]
struct Envelope<T> {
    data: T,
}

#[derive(Deserialize)]
struct Resource {
    #[serde(rename = "type")]
    kind: String,
    vmid: u32,
    node: String,
    name: Option<String>,
    status: Option<String>,
    template: Option<TemplateFlag>,
}

#[derive(Deserialize)]
#[serde(untagged)]
enum TemplateFlag {
    Boolean(bool),
    Integer(u8),
}

impl TemplateFlag {
    fn is_template(&self) -> bool {
        match self {
            Self::Boolean(value) => *value,
            Self::Integer(value) => *value != 0,
        }
    }
}

#[derive(Deserialize)]
struct AgentResult {
    result: Vec<Interface>,
}

#[derive(Deserialize)]
struct AgentOsInfo {
    result: OsInfo,
}

#[derive(Deserialize)]
struct OsInfo {
    id: Option<String>,
    name: Option<String>,
    #[serde(rename = "pretty-name")]
    pretty_name: Option<String>,
}

impl OsInfo {
    fn icon(&self) -> Option<String> {
        [
            self.pretty_name.as_deref(),
            self.id.as_deref(),
            self.name.as_deref(),
        ]
        .into_iter()
        .flatten()
        .find_map(provider_os_icon)
        .map(str::to_owned)
    }
}

#[derive(Deserialize)]
struct Interface {
    #[serde(rename = "ip-addresses", default)]
    addresses: Vec<InterfaceAddress>,
}

#[derive(Deserialize)]
struct InterfaceAddress {
    #[serde(rename = "ip-address")]
    ip: String,
}

fn management_origin(endpoint: &str) -> Result<Url, String> {
    let endpoint = endpoint.trim();
    let invalid = || {
        "Enter a Proxmox HTTPS host and optional port, without a path or credentials.".to_owned()
    };
    if endpoint.is_empty()
        || endpoint.len() > 512
        || endpoint
            .chars()
            .any(|c| c.is_control() || c.is_whitespace() || matches!(c, '@' | '\\' | '?' | '#'))
    {
        return Err(invalid());
    }
    let authority = endpoint.strip_prefix("https://").unwrap_or(endpoint);
    let authority = authority.strip_suffix('/').unwrap_or(authority);
    if authority.contains('/') {
        return Err(invalid());
    }
    let explicit_port = if let Some(ipv6) = authority.strip_prefix('[') {
        ipv6.split_once(']')
            .is_some_and(|(_, rest)| !rest.is_empty())
    } else {
        authority.contains(':')
    };
    if explicit_port {
        let port = authority
            .rsplit_once(':')
            .and_then(|(_, port)| port.parse::<u16>().ok())
            .filter(|port| *port != 0);
        if port.is_none() {
            return Err(invalid());
        }
    }
    let mut origin = Url::parse(&format!("https://{authority}/")).map_err(|_| invalid())?;
    if origin.host().is_none() {
        return Err(invalid());
    }
    if !explicit_port {
        origin.set_port(Some(8006)).map_err(|_| invalid())?;
    }
    Ok(origin)
}

fn token_header(username: &str, secret: &str) -> Result<HeaderValue, String> {
    let invalid = || "Provide a Proxmox API token ID (user@realm!token) and its secret.".to_owned();
    let (user_realm, token) = username.split_once('!').ok_or_else(invalid)?;
    let (user, realm) = user_realm.split_once('@').ok_or_else(invalid)?;
    let part_ok = |s: &str| {
        !s.is_empty()
            && s.len() <= 128
            && s.bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-' | b'.' | b'+'))
    };
    if ![user, realm, token].into_iter().all(part_ok)
        || secret.is_empty()
        || secret.len() > 128
        || !secret
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-')
    {
        return Err(invalid());
    }
    let value = Zeroizing::new(format!("PVEAPIToken={username}={secret}"));
    let mut header = HeaderValue::from_str(value.as_str()).map_err(|_| invalid())?;
    header.set_sensitive(true);
    Ok(header)
}

#[derive(Clone, Copy, Debug)]
enum ReadError {
    Forbidden,
    Unavailable,
    TooLarge,
    InvalidResponse,
}

async fn get<T: DeserializeOwned>(
    client: &Client,
    url: Url,
    auth: &HeaderValue,
    limit: usize,
) -> Result<T, ReadError> {
    let mut response = client
        .get(url)
        .header(AUTHORIZATION, auth.clone())
        .send()
        .await
        .map_err(|_| ReadError::Unavailable)?;
    let status = response.status();
    if matches!(status, StatusCode::UNAUTHORIZED | StatusCode::FORBIDDEN) {
        return Err(ReadError::Forbidden);
    }
    if !status.is_success() {
        return Err(ReadError::Unavailable);
    }
    if response
        .content_length()
        .is_some_and(|len| len > limit as u64)
    {
        return Err(ReadError::TooLarge);
    }
    let mut body = Vec::new();
    while let Some(chunk) = response.chunk().await.map_err(|_| ReadError::Unavailable)? {
        if chunk.len() > limit.saturating_sub(body.len()) {
            return Err(ReadError::TooLarge);
        }
        body.extend_from_slice(&chunk);
    }
    serde_json::from_slice::<Envelope<T>>(&body)
        .map(|envelope| envelope.data)
        .map_err(|_| ReadError::InvalidResponse)
}

fn valid_node(node: &str) -> bool {
    !node.is_empty()
        && node.len() <= 253
        && !node.starts_with('.')
        && node
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-' | b'.'))
}

fn guest_addresses(result: AgentResult) -> Vec<IpAddr> {
    let mut addresses: Vec<_> = result
        .result
        .into_iter()
        .flat_map(|interface| interface.addresses)
        .filter_map(|address| address.ip.parse::<IpAddr>().ok())
        .map(|ip| match ip {
            IpAddr::V6(v6) => v6.to_ipv4_mapped().map_or(ip, IpAddr::V4),
            _ => ip,
        })
        .filter(|ip| {
            !ip.is_unspecified()
                && !ip.is_loopback()
                && !ip.is_multicast()
                && match ip {
                    IpAddr::V4(v4) => !v4.is_link_local() && !v4.is_broadcast(),
                    IpAddr::V6(v6) => !v6.is_unicast_link_local(),
                }
        })
        .collect();
    addresses.sort_unstable();
    addresses.dedup();
    addresses
}

async fn guest(
    client: &Client,
    origin: &Url,
    auth: &HeaderValue,
    resource: Resource,
    deadline: tokio::time::Instant,
) -> VmCandidate {
    let Resource {
        vmid,
        node,
        name,
        status,
        ..
    } = resource;
    let valid_node = valid_node(&node);
    let (addresses, os_icon) = if valid_node
        && status.as_deref() == Some("running")
        && tokio::time::Instant::now() < deadline
    {
        let vmid = vmid.to_string();
        let guest_path = |operation| {
            let mut path = origin.clone();
            // Path segments on the fixed HTTPS origin; the node is not a DNS destination.
            let mut segments = path
                .path_segments_mut()
                .expect("HTTPS origin has path segments");
            segments.clear().extend([
                "api2", "json", "nodes", &node, "qemu", &vmid, "agent", operation,
            ]);
            drop(segments);
            path
        };
        let addresses = match tokio::time::timeout_at(
            deadline,
            get::<AgentResult>(
                client,
                guest_path("network-get-interfaces"),
                auth,
                INTERFACE_LIMIT,
            ),
        )
        .await
        {
            Ok(Ok(result)) => guest_addresses(result),
            Ok(Err(reason)) => {
                tracing::debug!(?reason, "Proxmox guest addresses unavailable");
                Vec::new()
            }
            Err(_) => {
                tracing::debug!("Proxmox guest address lookup reached its time limit");
                Vec::new()
            }
        };
        // Best effort within the existing request budget and concurrency cap.
        // This is a structured read, not guest execution or guest credentials.
        let os_icon = if tokio::time::Instant::now() >= deadline {
            None
        } else {
            match tokio::time::timeout_at(
                deadline,
                get::<AgentOsInfo>(client, guest_path("get-osinfo"), auth, OS_INFO_LIMIT),
            )
            .await
            {
                Ok(Ok(info)) => info.result.icon(),
                Ok(Err(reason)) => {
                    tracing::debug!(?reason, "Proxmox guest OS metadata unavailable");
                    None
                }
                Err(_) => None,
            }
        };
        (addresses, os_icon)
    } else {
        (Vec::new(), None)
    };
    let name: String = name
        .unwrap_or_default()
        .trim()
        .chars()
        .filter(|c| !c.is_control())
        .take(128)
        .collect();
    VmCandidate {
        stable_id: format!("qemu/{vmid}"),
        name: if name.is_empty() {
            format!("VM {vmid}")
        } else {
            name
        },
        host: None,
        addresses,
        os_icon,
    }
}

/// Return VM inventory without connecting to any guest or changing Proxmox state.
pub async fn discover(
    endpoint: &str,
    username: &str,
    secret: &str,
) -> Result<Vec<VmCandidate>, String> {
    let origin = management_origin(endpoint)?;
    let auth = token_header(username, secret)?;
    let client = Client::builder()
        .https_only(true)
        .redirect(Policy::none())
        .no_proxy()
        .connect_timeout(Duration::from_secs(3))
        .timeout(Duration::from_secs(5))
        .build()
        .map_err(|_| "Could not initialize the Proxmox HTTPS client.".to_owned())?;
    let list_url = origin
        .join("api2/json/cluster/resources?type=vm")
        .map_err(|_| "Could not construct the Proxmox inventory request.".to_owned())?;
    tracing::debug!("Reading Proxmox VM inventory");
    let resources = get::<Vec<Resource>>(&client, list_url, &auth, INVENTORY_LIMIT)
        .await
        .map_err(|error| {
            tracing::debug!(?error, "Proxmox inventory request failed");
            match error {
                ReadError::Forbidden => "Proxmox rejected the token. Check its expiration and VM audit permissions.",
                ReadError::Unavailable => "Could not read the Proxmox endpoint. Check the URL, connection and certificate trust.",
                ReadError::TooLarge => "The Proxmox inventory response exceeds the discovery limit.",
                ReadError::InvalidResponse => "The endpoint did not return a valid Proxmox VM inventory.",
            }
            .to_owned()
        })?;
    let mut resources: Vec<_> = resources
        .into_iter()
        .filter(|r| {
            r.kind == "qemu"
                && r.vmid > 0
                && !r.template.as_ref().is_some_and(TemplateFlag::is_template)
        })
        .collect();
    if resources.len() > MAX_VMS {
        return Err(
            "The Proxmox inventory exceeds 256 VMs. Use a token scoped to a smaller set.".into(),
        );
    }
    resources.sort_unstable_by_key(|resource| resource.vmid);
    if resources
        .windows(2)
        .any(|pair| pair[0].vmid == pair[1].vmid)
    {
        return Err("The Proxmox inventory returned duplicate VM identifiers.".into());
    }
    // Keep inventory rows even when the bounded guest address reads time out.
    let deadline = tokio::time::Instant::now() + GUEST_READ_BUDGET;
    let results: Vec<_> = stream::iter(resources)
        .map(|resource| guest(&client, &origin, &auth, resource, deadline))
        .buffered(IN_FLIGHT)
        .collect()
        .await;
    tracing::debug!(vm_count = results.len(), "Read Proxmox VM inventory");
    Ok(results)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn guest_os_info_uses_specific_guest_agent_metadata() {
        let envelope: Envelope<AgentOsInfo> = serde_json::from_str(
            r#"{"data":{"result":{"id":"debian","name":"Debian GNU/Linux","pretty-name":"Debian GNU/Linux 12 (bookworm)"}}}"#,
        ).unwrap();
        assert_eq!(envelope.data.result.icon().as_deref(), Some("os_debian"));
        let envelope: Envelope<AgentOsInfo> = serde_json::from_str(
            r#"{"data":{"result":{"id":"mswindows","pretty-name":"Microsoft Windows Server 2025"}}}"#,
        ).unwrap();
        assert_eq!(
            envelope.data.result.icon().as_deref(),
            Some("os_windows_server")
        );
    }

    #[test]
    fn management_origin_requires_a_single_https_origin() {
        assert_eq!(
            management_origin("pve.example").unwrap().as_str(),
            "https://pve.example:8006/"
        );
        assert_eq!(
            management_origin("https://[2001:db8::1]:443/")
                .unwrap()
                .as_str(),
            "https://[2001:db8::1]/"
        );
        for endpoint in [
            "http://pve.example",
            "https://user@pve.example",
            "https://pve.example:0",
            "https://pve.example:bad",
            "https://pve.example/path",
            "pve.example?a=b",
            "https://pve.example#fragment",
            "https://pve.example\\other.example",
        ] {
            assert!(management_origin(endpoint).is_err());
        }
    }

    #[test]
    fn token_header_is_redacted_and_rejects_delimiters() {
        let header = token_header("readonly@pve!inventory", "12345678-abcd").unwrap();
        assert!(header.is_sensitive());
        assert_eq!(
            header.to_str().unwrap(),
            "PVEAPIToken=readonly@pve!inventory=12345678-abcd"
        );
        assert!(token_header("readonly@pve!token=inject", "12345678-abcd").is_err());
        assert!(token_header("readonly@pve!inventory", "value\r\n").is_err());
    }

    #[test]
    fn guest_addresses_drop_unusable_candidates_and_deduplicate() {
        let response = r#"{"data":{"result":[{"name":"lo","ip-addresses":[{"ip-address":"::1"}]},{"name":"ens18","ip-addresses":[{"ip-address":"10.0.0.12"},{"ip-address":"::ffff:10.0.0.12"},{"ip-address":"fe80::cafe"},{"ip-address":"169.254.1.1"},{"ip-address":"2001:db8::2"},{"ip-address":"junk"}]},{"name":"down"}]}}"#;
        let envelope: Envelope<AgentResult> = serde_json::from_str(response).unwrap();
        assert_eq!(
            guest_addresses(envelope.data),
            vec![
                "10.0.0.12".parse::<IpAddr>().unwrap(),
                "2001:db8::2".parse().unwrap()
            ]
        );
        for node in ["other/host", "..", "%2e", ""] {
            assert!(!valid_node(node));
        }
    }
}
