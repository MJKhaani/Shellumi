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
    /// Allowlisted icon inferred from provider OS metadata, never from a VM name.
    pub os_icon: Option<String>,
}

/// Explicitly reviewed proposal. No discovery credential is kept in a plan.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ImportRow {
    pub stable_id: String,
    pub name: String,
    pub host: Option<(String, String)>,
    pub address: IpAddr,
    pub os_icon: Option<String>,
    pub ssh: bool,
    pub rdp: bool,
}

/// Map a provider OS descriptor (not a host label) to bundled artwork.
/// The remote string is never used as an asset path or persisted.
pub(super) fn provider_os_icon(value: &str) -> Option<&'static str> {
    let value = value.trim();
    if value.is_empty()
        || value.len() > 256
        || value
            .chars()
            .any(|c| c.is_control() || matches!(c, '/' | '\\'))
    {
        return None;
    }
    let value = value.to_ascii_lowercase();
    let starts = |prefixes: &[&str]| prefixes.iter().any(|&prefix| value.starts_with(prefix));
    Some(match value.as_str() {
        _ if starts(&["proxmox"]) => "os_proxmox",
        _ if starts(&["vmware esxi", "vmkernel", "esxi"]) => "os_vmware_esxi",
        _ if starts(&[
            "windows",
            "microsoft windows",
            "mswindows",
            "winnt",
            "win2k",
        ]) =>
        {
            if value.contains("server") || value.contains("srv") {
                "os_windows_server"
            } else {
                "os_windows"
            }
        }
        _ if starts(&["ubuntu"]) => "os_ubuntu",
        _ if starts(&["debian"]) => "os_debian",
        _ if starts(&["fedora"]) => "os_fedora",
        _ if starts(&["red hat enterprise linux", "rhel"]) => "os_rhel",
        _ if starts(&["rocky"]) => "os_rocky",
        _ if starts(&["almalinux"]) => "os_almalinux",
        _ if starts(&["centos"]) => "os_centos",
        _ if starts(&["arch linux", "archlinux"]) || value == "arch" => "os_arch",
        _ if starts(&["alpine"]) => "os_alpine",
        _ if starts(&["opensuse"]) => "os_opensuse",
        _ if starts(&["kali"]) => "os_kali",
        _ if starts(&["apple mac os", "mac os", "macos", "darwin"]) => "os_macos",
        _ if starts(&["freebsd"]) => "os_freebsd",
        _ if starts(&["netbsd"]) => "os_netbsd",
        _ if starts(&["openbsd"]) => "os_openbsd",
        _ if starts(&["android"]) => "os_android",
        _ if starts(&["otherlinux", "other linux", "linux"]) || value.contains(" linux") => {
            "os_linux"
        }
        _ => return None,
    })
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
    use super::{https_origin_key, provider_os_icon};

    #[test]
    fn provider_descriptors_map_to_specific_bundled_os_icons() {
        for (descriptor, icon) in [
            (
                "Microsoft Windows Server 2022 (64-bit)",
                "os_windows_server",
            ),
            ("windows9Server64Guest", "os_windows_server"),
            ("mswindows", "os_windows"),
            ("ubuntu64Guest", "os_ubuntu"),
            ("Red Hat Enterprise Linux 9 (64-bit)", "os_rhel"),
            ("Other Linux (64-bit)", "os_linux"),
            ("freebsd14_64Guest", "os_freebsd"),
            ("vmkernel7Guest", "os_vmware_esxi"),
            ("Proxmox VE", "os_proxmox"),
        ] {
            assert_eq!(provider_os_icon(descriptor), Some(icon));
            assert_eq!(crate::host_logo::icon_name(icon), Some(icon));
        }
        for unknown in ["other64Guest", "unknown", "../linux", "name\nubuntu"] {
            assert_eq!(provider_os_icon(unknown), None);
        }
    }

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
