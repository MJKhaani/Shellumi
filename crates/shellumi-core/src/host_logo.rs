//! Portable, allowlisted identifiers for bundled host profile artwork.

/// Existing protocol metadata key for a non-secret, advisory discovery hint.
pub const DISCOVERED_HOST_LOGO_KEY: &str = "discovered_host_logo";

/// Device-local override; absence follows the recognized platform default.
pub const SEPARATE_SSH_MONITOR_KEY: &str = "separate_ssh_monitor";

pub fn is_cisco(icon: Option<&str>) -> bool {
    matches!(
        icon,
        Some("os_cisco_switch" | "os_cisco_ios" | "os_cisco_nxos")
    )
}

pub fn separate_ssh_monitor(config: Option<&str>, recognized_icon: Option<&str>) -> bool {
    let config = config.and_then(|raw| serde_json::from_str::<serde_json::Value>(raw).ok());
    let fallback = || {
        is_cisco(recognized_icon)
            || config.as_ref().is_some_and(|value| {
                is_cisco(
                    value
                        .get(DISCOVERED_HOST_LOGO_KEY)
                        .and_then(|entry| entry.as_str()),
                )
            })
    };
    config
        .as_ref()
        .and_then(|value| value.get(SEPARATE_SSH_MONITOR_KEY)?.as_bool())
        .unwrap_or_else(fallback)
}

pub const HOST_LOGOS: &[(&str, &str)] = &[
    ("server", "Generic server"),
    ("os_linux", "Linux"),
    ("os_ubuntu", "Ubuntu"),
    ("os_debian", "Debian"),
    ("os_fedora", "Fedora"),
    ("os_rhel", "Red Hat Enterprise Linux"),
    ("os_rocky", "Rocky Linux"),
    ("os_almalinux", "AlmaLinux"),
    ("os_centos", "CentOS"),
    ("os_arch", "Arch Linux"),
    ("os_alpine", "Alpine Linux"),
    ("os_opensuse", "openSUSE"),
    ("os_kali", "Kali Linux"),
    ("os_macos", "macOS"),
    ("os_freebsd", "FreeBSD"),
    ("os_netbsd", "NetBSD"),
    ("os_openbsd", "OpenBSD"),
    ("os_windows", "Windows"),
    ("os_windows_server", "Windows Server"),
    ("os_android", "Android"),
    ("os_ios", "iOS"),
    ("os_cisco_switch", "Cisco switch"),
    ("os_cisco_ios", "Cisco IOS"),
    ("os_cisco_nxos", "Cisco NX-OS"),
    ("os_vmware_esxi", "VMware ESXi"),
    ("os_proxmox", "Proxmox VE"),
];

pub fn icon_name(value: &str) -> Option<&'static str> {
    HOST_LOGOS
        .iter()
        .find(|(id, _)| *id == value)
        .map(|&(id, _)| id)
}

pub fn label(icon: &str) -> Option<&'static str> {
    HOST_LOGOS
        .iter()
        .find(|(id, _)| *id == icon)
        .map(|&(_, label)| label)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cisco_default_respects_an_explicit_off_and_non_cisco_defaults_off() {
        assert!(separate_ssh_monitor(None, Some("os_cisco_ios")));
        assert!(separate_ssh_monitor(
            Some(r#"{"discovered_host_logo":"os_cisco_nxos"}"#),
            None
        ));
        assert!(!separate_ssh_monitor(
            Some(r#"{"separate_ssh_monitor":false}"#),
            Some("os_cisco_ios")
        ));
        assert!(!separate_ssh_monitor(
            Some(r#"{"separate_ssh_monitor":"yes"}"#),
            Some("os_ubuntu")
        ));
        assert!(separate_ssh_monitor(
            Some(r#"{"separate_ssh_monitor":true}"#),
            None
        ));
    }

    #[test]
    fn accepts_only_icon_pack_identifiers() {
        assert_eq!(icon_name("os_ubuntu"), Some("os_ubuntu"));
        assert_eq!(label("server"), Some("Generic server"));
        for unknown in [
            "",
            "os_UNKNOWN",
            "../secret",
            "https://example.invalid/logo",
        ] {
            assert_eq!(icon_name(unknown), None);
        }
    }
}
