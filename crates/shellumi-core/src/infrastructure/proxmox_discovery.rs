//! Read-only inventory of QEMU guests from a single Proxmox management origin.

use super::managed_discovery::{provider_os_icon, VmCandidate};
use crate::SecretString;
use futures_util::{stream, StreamExt};
use reqwest::{
    header::{HeaderValue, AUTHORIZATION, COOKIE},
    redirect::Policy,
    Client, RequestBuilder, StatusCode,
};
use serde::{de::DeserializeOwned, Deserialize};
use std::net::IpAddr;
use std::time::{Duration, Instant};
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
    fn is_set(&self) -> bool {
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
    auth: &InventoryAuth,
    limit: usize,
) -> Result<T, ReadError> {
    read_response(auth.apply(client.get(url)), limit).await
}

async fn read_response<T: DeserializeOwned>(
    request: RequestBuilder,
    limit: usize,
) -> Result<T, ReadError> {
    let mut response = request.send().await.map_err(|_| ReadError::Unavailable)?;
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
    let mut body = Zeroizing::new(Vec::new());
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
    auth: &InventoryAuth,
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

/// The management form selects one authentication method. Password authentication
/// requests a temporary session ticket; it never creates a server-side API token.
#[derive(Clone, Copy, Default, PartialEq, Eq)]
pub enum SignInMethod {
    #[default]
    Password,
    ApiToken,
}

#[derive(Clone, Copy, Default, PartialEq, Eq)]
pub enum CertificateVerification {
    #[default]
    Required,
    SkipForAttempt,
}

pub enum Discovery {
    Inventory(Vec<VmCandidate>),
    Authenticator(AuthenticatorChallenge),
}

/// Bound to the original origin, client trust policy and account. Contains no password.
pub struct AuthenticatorChallenge {
    client: Client,
    origin: Url,
    username: String,
    challenge: SecretString,
    expires: Instant,
}

enum InventoryAuth {
    Token(HeaderValue),
    Ticket(HeaderValue),
}

impl InventoryAuth {
    fn apply(&self, request: RequestBuilder) -> RequestBuilder {
        match self {
            Self::Token(value) => request.header(AUTHORIZATION, value.clone()),
            Self::Ticket(value) => request.header(COOKIE, value.clone()),
        }
    }
}

#[derive(Deserialize)]
struct TicketReply {
    username: String,
    #[serde(deserialize_with = "secret_from_string")]
    ticket: SecretString,
    #[serde(rename = "NeedTFA", default)]
    need_tfa: Option<TemplateFlag>,
}

fn secret_from_string<'de, D: serde::Deserializer<'de>>(
    deserializer: D,
) -> Result<SecretString, D::Error> {
    String::deserialize(deserializer).map(SecretString::new)
}

fn ticket_auth(ticket: &str) -> Result<InventoryAuth, String> {
    if !valid_ticket(ticket) || ticket.starts_with("PVE:!tfa!") {
        return Err("Proxmox did not return a usable session ticket.".into());
    }
    let mut cookie = Zeroizing::new(String::from("PVEAuthCookie="));
    cookie.extend(url::form_urlencoded::byte_serialize(ticket.as_bytes()).flat_map(str::chars));
    let mut value = HeaderValue::from_str(cookie.as_str())
        .map_err(|_| "Proxmox returned an invalid session ticket.")?;
    value.set_sensitive(true);
    Ok(InventoryAuth::Ticket(value))
}

fn valid_ticket(ticket: &str) -> bool {
    ticket.starts_with("PVE:")
        && ticket.len() <= 8192
        && ticket.bytes().all(|byte| byte.is_ascii_graphic())
}

fn allows_totp(ticket: &str) -> bool {
    let Some(payload) = ticket
        .strip_prefix("PVE:!tfa!")
        .and_then(|rest| rest.split(':').next())
    else {
        return false;
    };
    let Some((decoded, _)) = url::form_urlencoded::parse(payload.as_bytes()).next() else {
        return false;
    };
    serde_json::from_str::<serde_json::Value>(&decoded)
        .ok()
        .and_then(|challenge| challenge.get("totp").and_then(serde_json::Value::as_bool))
        .unwrap_or(false)
}

fn management_client(verification: CertificateVerification) -> Result<Client, String> {
    Client::builder()
        .https_only(true)
        .redirect(Policy::none())
        .no_proxy()
        .danger_accept_invalid_certs(verification == CertificateVerification::SkipForAttempt)
        .connect_timeout(Duration::from_secs(3))
        .timeout(Duration::from_secs(5))
        .build()
        .map_err(|_| "Could not initialize the Proxmox HTTPS client.".to_owned())
}

async fn request_ticket(
    client: &Client,
    origin: &Url,
    username: &str,
    response: &str,
    challenge: Option<&str>,
) -> Result<TicketReply, String> {
    let url = origin
        .join("api2/json/access/ticket")
        .map_err(|_| "Could not construct the Proxmox sign-in request.")?;
    let mut fields = vec![("username", username), ("password", response)];
    if let Some(challenge) = challenge {
        fields.push(("tfa-challenge", challenge));
    }
    read_response::<TicketReply>(client.post(url).form(&fields), 128 * 1024)
        .await
        .map_err(|reason| {
            tracing::debug!(?reason, second_factor = challenge.is_some(), "Proxmox sign-in failed");
            match (reason, challenge.is_some()) {
                (ReadError::Forbidden, true) => "Proxmox rejected the code or the challenge expired. Sign in again.",
                (ReadError::Forbidden, false) => "Proxmox rejected the sign-in. Check the username, realm, and password.",
                (ReadError::Unavailable, _) => "Could not reach the Proxmox sign-in endpoint. Check the address and TLS certificate.",
                _ => "Proxmox returned an unexpected sign-in response.",
            }.to_owned()
        })
}

/// Return read-only inventory, or a native TOTP challenge if required.
pub async fn discover(
    endpoint: &str,
    username: &str,
    secret: &str,
    method: SignInMethod,
    verification: CertificateVerification,
) -> Result<Discovery, String> {
    let origin = management_origin(endpoint)?;
    let client = management_client(verification)?;
    tracing::debug!(
        api_token = method == SignInMethod::ApiToken,
        verify_certificate = verification == CertificateVerification::Required,
        "Starting Proxmox discovery"
    );
    discover_on(client, origin, username, secret, method).await
}

async fn discover_on(
    client: Client,
    origin: Url,
    username: &str,
    secret: &str,
    method: SignInMethod,
) -> Result<Discovery, String> {
    let auth = match method {
        SignInMethod::ApiToken => InventoryAuth::Token(token_header(username, secret)?),
        SignInMethod::Password => {
            if !username.split_once('@').is_some_and(|(name, realm)| {
                !name.is_empty() && !realm.is_empty() && !realm.contains('@')
            }) || username.len() > 64
                || username
                    .chars()
                    .any(|c| c.is_control() || c.is_whitespace())
                || secret.is_empty()
                || secret.len() > 4096
            {
                return Err("Provide a Proxmox username with its realm and a password.".into());
            }
            let reply = request_ticket(&client, &origin, username, secret, None).await?;
            if reply.need_tfa.as_ref().is_some_and(TemplateFlag::is_set)
                || reply.ticket.expose_secret().starts_with("PVE:!tfa!")
            {
                if !valid_ticket(reply.ticket.expose_secret())
                    || !allows_totp(reply.ticket.expose_secret())
                {
                    return Err("This Proxmox sign-in needs an unsupported MFA method. Use a scoped API token instead.".into());
                }
                if reply.username.is_empty()
                    || reply.username.len() > 64
                    || reply
                        .username
                        .chars()
                        .any(|c| c.is_control() || c.is_whitespace())
                {
                    return Err("Proxmox returned an invalid account for verification.".into());
                }
                tracing::debug!("Proxmox requested authenticator verification");
                return Ok(Discovery::Authenticator(AuthenticatorChallenge {
                    client,
                    origin,
                    username: reply.username,
                    challenge: reply.ticket,
                    expires: Instant::now() + Duration::from_secs(120),
                }));
            }
            ticket_auth(reply.ticket.expose_secret())?
        }
    };
    read_inventory(&client, &origin, &auth)
        .await
        .map(Discovery::Inventory)
}

impl AuthenticatorChallenge {
    /// One user action, on the same HTTPS origin and trust policy as the password step.
    pub async fn verify(self, code: &str) -> Result<Vec<VmCandidate>, String> {
        if Instant::now() >= self.expires {
            return Err("The Proxmox sign-in challenge expired. Sign in again.".into());
        }
        if code.len() != 6 || !code.bytes().all(|byte| byte.is_ascii_digit()) {
            return Err("Enter the six-digit authenticator code.".into());
        }
        let response = Zeroizing::new(format!("totp:{code}"));
        let reply = request_ticket(
            &self.client,
            &self.origin,
            &self.username,
            response.as_str(),
            Some(self.challenge.expose_secret()),
        )
        .await?;
        if reply.need_tfa.as_ref().is_some_and(TemplateFlag::is_set) {
            return Err("Proxmox did not finish verification. Sign in again.".into());
        }
        let auth = ticket_auth(reply.ticket.expose_secret())?;
        read_inventory(&self.client, &self.origin, &auth).await
    }
}

async fn read_inventory(
    client: &Client,
    origin: &Url,
    auth: &InventoryAuth,
) -> Result<Vec<VmCandidate>, String> {
    let list_url = origin
        .join("api2/json/cluster/resources?type=vm")
        .map_err(|_| "Could not construct the Proxmox inventory request.".to_owned())?;
    tracing::debug!("Reading Proxmox VM inventory");
    let resources = get::<Vec<Resource>>(client, list_url, auth, INVENTORY_LIMIT)
        .await
        .map_err(|error| {
            tracing::debug!(?error, "Proxmox inventory request failed");
            match error {
                ReadError::Forbidden => "Proxmox denied inventory access. Check the account or token and VM audit permissions.",
                ReadError::Unavailable => "Could not read the Proxmox endpoint. Check the URL, connection and certificate trust.",
                ReadError::TooLarge => "The Proxmox inventory response exceeds the discovery limit.",
                ReadError::InvalidResponse => "The endpoint did not return a valid Proxmox VM inventory.",
            }
            .to_owned()
        })?;
    let mut resources: Vec<_> = resources
        .into_iter()
        .filter(|r| {
            r.kind == "qemu" && r.vmid > 0 && !r.template.as_ref().is_some_and(TemplateFlag::is_set)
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
        .map(|resource| guest(client, origin, auth, resource, deadline))
        .buffered(IN_FLIGHT)
        .collect()
        .await;
    tracing::debug!(vm_count = results.len(), "Read Proxmox VM inventory");
    Ok(results)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn password_mfa_and_token_discovery_use_separate_same_origin_credentials() {
        use std::io::{BufRead, BufReader, Read, Write};

        let listener = std::net::TcpListener::bind(("127.0.0.1", 0)).unwrap();
        let endpoint = listener.local_addr().unwrap();
        let challenge = "PVE:!tfa!%7B%22totp%22%3Atrue%7D:TEST::SIGNATURE";
        let ticket = "PVE:operator@pve:TEST::SIGNATURE";
        let replies = [
            format!(
                r#"{{"data":{{"username":"operator@pve","NeedTFA":1,"ticket":"{challenge}"}}}}"#
            ),
            format!(r#"{{"data":{{"username":"operator@pve","ticket":"{ticket}"}}}}"#),
            r#"{"data":[]}"#.to_owned(),
            r#"{"data":[]}"#.to_owned(),
        ];
        listener.set_nonblocking(true).unwrap();
        let server = std::thread::spawn(move || {
            let deadline = Instant::now() + Duration::from_secs(8);
            for (index, reply) in replies.into_iter().enumerate() {
                let mut connection = loop {
                    match listener.accept() {
                        Ok((stream, _)) => break stream,
                        Err(error)
                            if error.kind() == std::io::ErrorKind::WouldBlock
                                && Instant::now() < deadline =>
                        {
                            std::thread::sleep(Duration::from_millis(5));
                        }
                        Err(error) => panic!("fixture accept: {error}"),
                    }
                };
                connection.set_nonblocking(false).unwrap();
                connection
                    .set_read_timeout(Some(Duration::from_secs(3)))
                    .unwrap();
                let mut reader = BufReader::new(&mut connection);
                let mut request = String::new();
                reader.read_line(&mut request).unwrap();
                let mut headers = String::new();
                loop {
                    let mut line = String::new();
                    assert!(reader.read_line(&mut line).unwrap() > 0);
                    if line == "\r\n" {
                        break;
                    }
                    headers.push_str(&line.to_ascii_lowercase());
                }
                let length = headers
                    .lines()
                    .find_map(|line| line.strip_prefix("content-length:")?.trim().parse().ok())
                    .unwrap_or(0);
                let mut body = vec![0; length];
                reader.read_exact(&mut body).unwrap();
                if index < 2 {
                    assert!(request.starts_with("POST /api2/json/access/ticket "));
                    assert!(!headers.contains("cookie:") && !headers.contains("authorization:"));
                    let fields: std::collections::BTreeMap<_, _> =
                        url::form_urlencoded::parse(&body).collect();
                    assert_eq!(fields["username"], "operator@pve");
                    if index == 0 {
                        assert_eq!(fields["password"], "fixture-password");
                        assert!(!fields.contains_key("tfa-challenge"));
                    } else {
                        assert_eq!(fields["password"], "totp:123456");
                        assert_eq!(fields["tfa-challenge"], challenge);
                        assert!(!body
                            .windows(b"fixture-password".len())
                            .any(|v| v == b"fixture-password"));
                    }
                } else {
                    assert!(request.starts_with("GET /api2/json/cluster/resources?type=vm "));
                    if index == 2 {
                        assert!(headers.contains(
                            "cookie: pveauthcookie=pve%3aoperator%40pve%3atest%3a%3asignature"
                        ));
                        assert!(!headers.contains("authorization:"));
                    } else {
                        assert!(headers.contains(
                            "authorization: pveapitoken=operator@pve!fixture=token-secret"
                        ));
                        assert!(!headers.contains("cookie:"));
                    }
                }
                write!(
                    connection,
                    "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{reply}",
                    reply.len()
                )
                .unwrap();
            }
        });
        let origin = Url::parse(&format!("http://{endpoint}/")).unwrap();
        // Only fixtures inject a plain loopback client; public entry points require HTTPS.
        let client = Client::builder()
            .redirect(Policy::none())
            .no_proxy()
            .build()
            .unwrap();
        let Discovery::Authenticator(pending) = discover_on(
            client.clone(),
            origin.clone(),
            "operator@pve",
            "fixture-password",
            SignInMethod::Password,
        )
        .await
        .unwrap() else {
            panic!("expected an authenticator challenge");
        };
        assert!(pending.verify("123456").await.unwrap().is_empty());
        assert!(matches!(
            discover_on(client, origin, "operator@pve!fixture", "token-secret", SignInMethod::ApiToken)
                .await.unwrap(),
            Discovery::Inventory(items) if items.is_empty()
        ));
        server.join().unwrap();
    }

    #[tokio::test]
    async fn untrusted_proxmox_tls_requires_a_single_explicit_attempt() {
        use rustls::pki_types::{pem::PemObject as _, CertificateDer, PrivateKeyDer};
        use std::io::{BufRead, BufReader, ErrorKind, Write};
        let certificate = CertificateDer::from_pem_slice(include_bytes!(
            "../../../shellumi-rdp/tests/fixtures/shared_tls/server.pem"
        ))
        .unwrap();
        let key = PrivateKeyDer::from_pem_slice(include_bytes!(
            "../../../shellumi-rdp/tests/fixtures/shared_tls/server-key.pem"
        ))
        .unwrap();
        let config = std::sync::Arc::new(
            rustls::ServerConfig::builder_with_provider(
                rustls::crypto::ring::default_provider().into(),
            )
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_no_client_auth()
            .with_single_cert(vec![certificate], key)
            .unwrap(),
        );
        let listener = std::net::TcpListener::bind(("127.0.0.1", 0)).unwrap();
        let endpoint = format!("https://{}", listener.local_addr().unwrap());
        listener.set_nonblocking(true).unwrap();
        let server = std::thread::spawn(move || {
            let deadline = Instant::now() + Duration::from_secs(12);
            for expects_http in [false, true, false] {
                let stream = loop {
                    match listener.accept() {
                        Ok((stream, _)) => break stream,
                        Err(error)
                            if error.kind() == ErrorKind::WouldBlock
                                && Instant::now() < deadline =>
                        {
                            std::thread::sleep(Duration::from_millis(5));
                        }
                        Err(error) => panic!("TLS fixture accept: {error}"),
                    }
                };
                stream.set_nonblocking(false).unwrap();
                stream
                    .set_read_timeout(Some(Duration::from_secs(3)))
                    .unwrap();
                stream
                    .set_write_timeout(Some(Duration::from_secs(3)))
                    .unwrap();
                let session = rustls::ServerConnection::new(config.clone()).unwrap();
                let mut tls = rustls::StreamOwned::new(session, stream);
                let mut reader = BufReader::new(&mut tls);
                let mut first = String::new();
                let result = reader.read_line(&mut first);
                if !expects_http {
                    match result {
                        Ok(0) => (),
                        Err(error) => assert!(!matches!(
                            error.kind(),
                            ErrorKind::TimedOut | ErrorKind::WouldBlock
                        )),
                        Ok(_) => panic!("unverified peer received HTTP bytes"),
                    }
                    continue;
                }
                assert!(result.unwrap() > 0);
                assert!(first.starts_with("GET /api2/json/cluster/resources?type=vm "));
                let mut authorized = false;
                loop {
                    let mut line = String::new();
                    assert!(reader.read_line(&mut line).unwrap() > 0);
                    if line == "\r\n" {
                        break;
                    }
                    authorized |= line.trim().eq_ignore_ascii_case(
                        "authorization: pveapitoken=operator@pve!inventory=fixture-secret",
                    );
                }
                assert!(authorized);
                let body = r#"{"data":[]}"#;
                write!(
                    tls,
                    "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                )
                .unwrap();
                tls.flush().unwrap();
            }
        });
        for verification in [
            CertificateVerification::Required,
            CertificateVerification::SkipForAttempt,
            CertificateVerification::Required,
        ] {
            let result = discover(
                &endpoint,
                "operator@pve!inventory",
                "fixture-secret",
                SignInMethod::ApiToken,
                verification,
            )
            .await;
            if verification == CertificateVerification::SkipForAttempt {
                assert!(matches!(result, Ok(Discovery::Inventory(items)) if items.is_empty()));
            } else {
                assert!(result.is_err());
            }
        }
        server.join().unwrap();
    }

    #[test]
    fn signed_challenges_cannot_be_used_as_inventory_cookies() {
        let totp = "PVE:!tfa!%7B%22totp%22%3Atrue%7D:TEST::SIGNATURE";
        let only_key = "PVE:!tfa!%7B%22webauthn%22%3A%7B%7D%7D:TEST::SIGNATURE";
        assert!(allows_totp(totp));
        assert!(!allows_totp(only_key));
        assert!(ticket_auth(totp).is_err());
        assert!(ticket_auth("PVE:foo\r\nCookie: bad").is_err());
        assert!(matches!(ticket_auth("PVE:operator@pve:TEST::SIGNATURE"),
            Ok(InventoryAuth::Ticket(cookie)) if cookie.is_sensitive()));
    }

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
