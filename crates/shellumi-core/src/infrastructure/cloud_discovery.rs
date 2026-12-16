//! Read-only, in-memory discovery from the public AWS, Azure and DigitalOcean APIs.

mod aws;
mod azure;
mod digitalocean;

use std::collections::{BTreeMap, HashSet};
use std::net::IpAddr;
use std::time::Duration;

use reqwest::{Client, RequestBuilder, StatusCode};
use serde_json::Value;
use url::Url;

use super::CloudProviderKind;

const MAX_INSTANCES: usize = 1024;
const MAX_PAGES: usize = 64;
const MAX_BODY: usize = 8 * 1024 * 1024;
const MAX_SEQUENCE_BYTES: usize = 32 * 1024 * 1024;
const MAX_ADDRESSES: usize = 128;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum CloudGuestOs {
    Windows,
    Linux,
    Unknown,
}

/// An inventory item, not a connection authorization. Missing addresses stay missing.
#[derive(Debug, Eq, PartialEq)]
pub struct CloudInstance {
    pub id: String,
    pub name: String,
    pub location: Option<String>,
    pub state: Option<String>,
    pub instance_type: Option<String>,
    pub os: CloudGuestOs,
    pub suggested_username: Option<String>,
    pub public_ips: Vec<IpAddr>,
    pub private_ips: Vec<IpAddr>,
    /// Provider reported the address but not whether it is public or private.
    pub unclassified_ips: Vec<IpAddr>,
    pub tags: BTreeMap<String, String>,
}

impl CloudInstance {
    fn new(id: String, name: String) -> Self {
        Self {
            id,
            name,
            location: None,
            state: None,
            instance_type: None,
            os: CloudGuestOs::Unknown,
            suggested_username: None,
            public_ips: Vec::new(),
            private_ips: Vec::new(),
            unclassified_ips: Vec::new(),
            tags: BTreeMap::new(),
        }
    }

    fn add_address(
        &mut self,
        public: bool,
        value: Option<&str>,
    ) -> Result<(), CloudDiscoveryError> {
        Self::remember_address(
            if public {
                &mut self.public_ips
            } else {
                &mut self.private_ips
            },
            value,
        )
    }

    fn remember_address(
        addresses: &mut Vec<IpAddr>,
        value: Option<&str>,
    ) -> Result<(), CloudDiscoveryError> {
        let Some(ip) = value.and_then(|s| s.parse::<IpAddr>().ok()) else {
            return Ok(());
        };
        if ip.is_unspecified() || ip.is_loopback() || ip.is_multicast() {
            return Ok(());
        }
        if !addresses.contains(&ip) {
            if addresses.len() >= MAX_ADDRESSES {
                return Err(CloudDiscoveryError::Limit);
            }
            addresses.push(ip);
        }
        Ok(())
    }
}

/// Borrowed, caller-supplied credentials; deliberately neither Debug nor Serialize.
pub enum CloudDiscoverySource<'a> {
    Aws {
        region: &'a str,
        access_key_id: &'a str,
        secret_access_key: &'a str,
        session_token: Option<&'a str>,
    },
    Azure {
        subscription_id: &'a str,
        auth: AzureAuth<'a>,
    },
    DigitalOcean {
        token: &'a str,
    },
}

pub enum AzureAuth<'a> {
    AccessToken(&'a str),
    ClientCredentials {
        tenant_id: &'a str,
        client_id: &'a str,
        client_secret: &'a str,
    },
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum CloudDiscoveryError {
    InvalidInput,
    Authentication,
    PermissionDenied,
    RateLimited,
    Timeout,
    Transport,
    Http(u16),
    UnexpectedResponse,
    InvalidPagination,
    Limit,
}

impl std::fmt::Display for CloudDiscoveryError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Http(code) => write!(f, "The cloud API returned HTTP {code}."),
            other => f.write_str(match other {
                Self::InvalidInput => "Check the cloud scope and credentials.",
                Self::Authentication => "The cloud API did not accept the credential.",
                Self::PermissionDenied => {
                    "The credential lacks a required cloud inventory permission."
                }
                Self::RateLimited => "The cloud API rate limit was reached. Try again later.",
                Self::Timeout => "Cloud discovery timed out.",
                Self::Transport => "Could not reach or verify the cloud API over HTTPS.",
                Self::UnexpectedResponse => {
                    "The cloud API returned an unexpected inventory response."
                }
                Self::InvalidPagination => "The cloud API returned an invalid inventory page link.",
                Self::Limit => {
                    "Cloud inventory exceeded the discovery limit. Narrow the source scope."
                }
                Self::Http(_) => unreachable!(),
            }),
        }
    }
}

impl std::error::Error for CloudDiscoveryError {}

/// Fetch one complete inventory or an error; never save or connect to discovered hosts.
pub async fn discover_cloud(
    source: CloudDiscoverySource<'_>,
) -> Result<Vec<CloudInstance>, CloudDiscoveryError> {
    let kind = match source {
        CloudDiscoverySource::Aws { .. } => CloudProviderKind::Aws,
        CloudDiscoverySource::Azure { .. } => CloudProviderKind::Azure,
        CloudDiscoverySource::DigitalOcean { .. } => CloudProviderKind::DigitalOcean,
    };
    tracing::debug!(provider = kind.as_str(), "Starting cloud inventory read");
    let result = async {
        let client = Client::builder()
            .https_only(true)
            .no_proxy()
            .redirect(reqwest::redirect::Policy::none())
            .connect_timeout(Duration::from_secs(6))
            .timeout(Duration::from_secs(16))
            .build()
            .map_err(|_| CloudDiscoveryError::Transport)?;
        tokio::time::timeout(Duration::from_secs(90), async {
            match source {
                CloudDiscoverySource::Aws {
                    region,
                    access_key_id,
                    secret_access_key,
                    session_token,
                } => {
                    aws::discover(
                        &client,
                        region,
                        access_key_id,
                        secret_access_key,
                        session_token,
                    )
                    .await
                }
                CloudDiscoverySource::Azure {
                    subscription_id,
                    auth,
                } => azure::discover(&client, subscription_id, auth).await,
                CloudDiscoverySource::DigitalOcean { token } => {
                    digitalocean::discover(&client, token).await
                }
            }
        })
        .await
        .map_err(|_| CloudDiscoveryError::Timeout)?
    }
    .await;
    match &result {
        Ok(items) => tracing::debug!(
            provider = kind.as_str(),
            count = items.len(),
            "Read cloud inventory"
        ),
        Err(error) => tracing::warn!(
            provider = kind.as_str(),
            ?error,
            "Cloud inventory read failed"
        ),
    }
    result
}

fn transport_failure(err: reqwest::Error) -> CloudDiscoveryError {
    if err.is_timeout() {
        CloudDiscoveryError::Timeout
    } else {
        CloudDiscoveryError::Transport
    }
}

fn status_failure(status: StatusCode) -> CloudDiscoveryError {
    match status {
        StatusCode::UNAUTHORIZED => CloudDiscoveryError::Authentication,
        StatusCode::FORBIDDEN => CloudDiscoveryError::PermissionDenied,
        StatusCode::TOO_MANY_REQUESTS => CloudDiscoveryError::RateLimited,
        other => CloudDiscoveryError::Http(other.as_u16()),
    }
}

async fn limited_body(
    mut response: reqwest::Response,
) -> Result<zeroize::Zeroizing<Vec<u8>>, CloudDiscoveryError> {
    if response
        .content_length()
        .is_some_and(|n| n > MAX_BODY as u64)
    {
        return Err(CloudDiscoveryError::Limit);
    }
    let mut data = zeroize::Zeroizing::new(Vec::new());
    while let Some(chunk) = response.chunk().await.map_err(transport_failure)? {
        if data.len() + chunk.len() > MAX_BODY {
            return Err(CloudDiscoveryError::Limit);
        }
        data.extend_from_slice(&chunk);
    }
    Ok(data)
}

async fn fetch_json(
    request: RequestBuilder,
    pages: &mut PageGuard,
) -> Result<Value, CloudDiscoveryError> {
    let response = request.send().await.map_err(transport_failure)?;
    if !response.status().is_success() {
        return Err(status_failure(response.status()));
    }
    let bytes = limited_body(response).await?;
    pages.add_bytes(bytes.len())?;
    serde_json::from_slice(&bytes).map_err(|_| CloudDiscoveryError::UnexpectedResponse)
}

fn valid_secret(secret: &str) -> bool {
    !secret.is_empty() && secret.len() <= 16_384 && !secret.chars().any(char::is_control)
}

fn bearer(client: &Client, url: Url, token: &str) -> Result<RequestBuilder, CloudDiscoveryError> {
    if !valid_secret(token) || !token.bytes().all(|b| b.is_ascii_graphic()) {
        return Err(CloudDiscoveryError::InvalidInput);
    }
    let mut header = reqwest::header::HeaderValue::from_str(&format!("Bearer {token}"))
        .map_err(|_| CloudDiscoveryError::InvalidInput)?;
    header.set_sensitive(true);
    Ok(client
        .get(url)
        .header(reqwest::header::AUTHORIZATION, header))
}

fn required_str<'a>(node: &'a Value, field: &str) -> Result<&'a str, CloudDiscoveryError> {
    node.get(field)
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty())
        .ok_or(CloudDiscoveryError::UnexpectedResponse)
}

fn string(node: &Value, field: &str) -> Option<String> {
    node.get(field)
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty())
        .map(str::to_owned)
}

fn next_link(value: &Value) -> Result<Option<&str>, CloudDiscoveryError> {
    match value {
        Value::Null => Ok(None),
        Value::String(s) if s.is_empty() => Ok(None),
        Value::String(s) if s.len() <= 16_384 => Ok(Some(s)),
        _ => Err(CloudDiscoveryError::InvalidPagination),
    }
}

/// Server-issued links are data, not authorized destinations.
fn continuation(first: &Url, raw: &str) -> Result<Url, CloudDiscoveryError> {
    let next = first
        .join(raw)
        .map_err(|_| CloudDiscoveryError::InvalidPagination)?;
    if next.origin() != first.origin()
        || !next.username().is_empty()
        || next.password().is_some()
        || next.fragment().is_some()
        || !next.path().eq_ignore_ascii_case(first.path())
    {
        return Err(CloudDiscoveryError::InvalidPagination);
    }
    Ok(next)
}

#[derive(Default)]
struct PageGuard {
    seen: HashSet<String>,
    bytes: usize,
}

impl PageGuard {
    fn add_bytes(&mut self, length: usize) -> Result<(), CloudDiscoveryError> {
        self.bytes += length;
        if self.bytes > MAX_SEQUENCE_BYTES {
            return Err(CloudDiscoveryError::Limit);
        }
        Ok(())
    }

    fn visit(&mut self, cursor: &str) -> Result<(), CloudDiscoveryError> {
        if self.seen.len() >= MAX_PAGES {
            return Err(CloudDiscoveryError::Limit);
        }
        if !self.seen.insert(cursor.to_owned()) {
            return Err(CloudDiscoveryError::InvalidPagination);
        }
        Ok(())
    }
}

#[derive(Default)]
struct Inventory(BTreeMap<String, CloudInstance>);

impl Inventory {
    fn insert(&mut self, instance: CloudInstance) -> Result<(), CloudDiscoveryError> {
        if let Some(old) = self.0.get(&instance.id) {
            return if old == &instance {
                Ok(())
            } else {
                Err(CloudDiscoveryError::UnexpectedResponse)
            };
        }
        if self.0.len() >= MAX_INSTANCES {
            return Err(CloudDiscoveryError::Limit);
        }
        self.0.insert(instance.id.clone(), instance);
        Ok(())
    }

    fn finish(self) -> Vec<CloudInstance> {
        self.0.into_values().collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cloud_pagination_cannot_leave_the_original_inventory_route() {
        let url = Url::parse("https://api.digitalocean.com/v2/droplets?page=1").unwrap();
        assert!(continuation(&url, "?page=2").is_ok());
        for invalid in [
            "https://example.com/v2/droplets",
            "http://api.digitalocean.com/v2/droplets",
            "https://api.digitalocean.com:8443/v2/droplets",
            "https://user@api.digitalocean.com/v2/droplets",
            "/v2/account",
            "/v2/droplets#anchor",
        ] {
            assert_eq!(
                continuation(&url, invalid),
                Err(CloudDiscoveryError::InvalidPagination)
            );
        }
        let mut pages = PageGuard::default();
        assert!(pages.visit("first").is_ok());
        assert_eq!(
            pages.visit("first"),
            Err(CloudDiscoveryError::InvalidPagination)
        );
    }
}
