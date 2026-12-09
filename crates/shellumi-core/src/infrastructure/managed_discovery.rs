//! Non-secret boundaries between management providers, preview, and vault import.

use std::net::IpAddr;

/// VM reported by a management API. Addresses are hints, not verified services.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct VmCandidate {
    pub stable_id: String,
    pub name: String,
    /// Stable host ID and label (vCenter managed inventory only).
    pub host: Option<(String, String)>,
    pub addresses: Vec<IpAddr>,
}

/// Explicitly reviewed proposal. No discovery credential is kept in a plan.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ImportRow {
    pub stable_id: String,
    pub name: String,
    pub host: Option<(String, String)>,
    pub address: IpAddr,
    pub ssh: bool,
    pub rdp: bool,
}

/// Resolve a stable source key without including application credentials.
pub fn https_origin_key(endpoint: &str, default_port: u16) -> Option<String> {
    let url = url::Url::parse(endpoint).ok()?;
    if url.scheme() != "https"
        || !url.username().is_empty()
        || url.password().is_some()
        || url.path() != "/"
        || url.query().is_some()
        || url.fragment().is_some()
    {
        return None;
    }
    Some(format!(
        "{}:{}",
        url.host_str()?,
        url.port().unwrap_or(default_port)
    ))
}

#[cfg(test)]
mod tests {
    use super::https_origin_key;

    #[test]
    fn management_origin_keys_are_scheme_validated_and_exclude_credentials() {
        assert_eq!(
            https_origin_key("https://manager.example", 8006).as_deref(),
            Some("manager.example:8006")
        );
        assert_eq!(
            https_origin_key("https://manager.example:8443/", 443).as_deref(),
            Some("manager.example:8443")
        );
        for value in [
            "http://manager.example",
            "https://user:password@manager.example",
            "https://manager.example/sdk",
            "https://manager.example/?query=1",
        ] {
            assert!(https_origin_key(value, 443).is_none());
        }
    }
}
