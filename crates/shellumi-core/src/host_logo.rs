//! Portable, allowlisted identifiers for bundled host profile artwork.

/// Existing protocol metadata key for a non-secret, advisory discovery hint.
pub const DISCOVERED_HOST_LOGO_KEY: &str = "discovered_host_logo";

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
