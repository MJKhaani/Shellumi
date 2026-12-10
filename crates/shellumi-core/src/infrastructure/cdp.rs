//! Offline decoding of detailed CDP transcripts. Produces hints for review, not connection targets.

use std::{fmt, net::IpAddr};

const MAX_TRANSCRIPT_BYTES: usize = 1024 * 1024;
const MAX_NEIGHBORS: usize = 1024;
const MAX_ADDRESSES: usize = 32;

/// An advertised switch, including ones without a usable address.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CdpSwitch {
    pub device_id: String,
    /// Prefer explicit management addresses, but do not auto-select an address.
    pub management_addresses: Vec<IpAddr>,
    /// Entry addresses on IOS, or advertised interface addresses on NX-OS.
    pub entry_addresses: Vec<IpAddr>,
    /// Cisco-advertised platform/software hint, never inferred from device ID.
    pub os_icon: Option<String>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CdpParseError {
    OutputLimit,
    TerminalOutput,
    CommandRejected,
    UnrecognizedOutput,
}

impl fmt::Display for CdpParseError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::OutputLimit => "CDP output is too large to preview.",
            Self::TerminalOutput => {
                "Provide complete plain-text CDP output without paging or terminal controls."
            }
            Self::CommandRejected => "The switch rejected the CDP command.",
            Self::UnrecognizedOutput => "No recognizable detailed CDP output was found.",
        })
    }
}

impl std::error::Error for CdpParseError {}

#[derive(Default, Clone, Copy)]
enum AddressSection {
    #[default]
    None,
    Entry,
    Management,
}

struct Draft {
    row: CdpSwitch,
    is_switch: bool,
    section: AddressSection,
    version_follows: bool,
}

fn append_switch(switches: &mut Vec<CdpSwitch>, draft: Option<Draft>) -> Result<(), CdpParseError> {
    if let Some(draft) = draft.filter(|draft| draft.is_switch) {
        if switches.len() == MAX_NEIGHBORS {
            return Err(CdpParseError::OutputLimit);
        }
        switches.push(draft.row);
    }
    Ok(())
}

/// Shape validation only. A syntactically usable IP has not been verified or authorized.
fn advertised_address(raw: &str) -> Option<IpAddr> {
    let ip: IpAddr = raw.split_ascii_whitespace().next()?.parse().ok()?;
    let ip = ip.to_canonical();
    let usable = match ip {
        IpAddr::V4(ip) => {
            !(ip.is_unspecified()
                || ip.is_loopback()
                || ip.is_link_local()
                || ip.is_multicast()
                || ip.is_broadcast()
                || ip.octets()[0] == 0
                || ip.octets()[0] >= 240)
        }
        IpAddr::V6(ip) => {
            !(ip.is_unspecified()
                || ip.is_loopback()
                || ip.is_unicast_link_local()
                || ip.is_multicast())
        }
    };
    usable.then_some(ip)
}

fn parse_transcript(input: &str) -> Result<Vec<CdpSwitch>, CdpParseError> {
    if input.len() > MAX_TRANSCRIPT_BYTES {
        return Err(CdpParseError::OutputLimit);
    }
    if input.contains("--More--")
        || input
            .chars()
            .any(|c| c.is_control() && !matches!(c, '\n' | '\r' | '\t'))
    {
        return Err(CdpParseError::TerminalOutput);
    }

    let mut switches = Vec::new();
    let mut current = None;
    let mut saw_record = false;
    let mut saw_explicit_empty = false;
    for raw_line in input.lines() {
        let line = raw_line.trim();
        let lower = line.to_ascii_lowercase();
        if lower.starts_with("% invalid input")
            || lower.starts_with("% incomplete command")
            || lower.starts_with("% authorization")
            || lower.starts_with("% cdp is not enabled")
        {
            return Err(CdpParseError::CommandRejected);
        }
        if matches!(
            lower.as_str(),
            "total cdp entries displayed : 0" | "total cdp entries displayed: 0"
        ) {
            saw_explicit_empty = true;
        }
        if let Some((field, value)) = line.split_once(':') {
            if field.trim().eq_ignore_ascii_case("device id") {
                append_switch(&mut switches, current.take())?;
                let name = value.trim();
                if !name.is_empty() && name.len() <= 255 && !name.chars().any(char::is_control) {
                    saw_record = true;
                    current = Some(Draft {
                        row: CdpSwitch {
                            device_id: name.to_owned(),
                            management_addresses: Vec::new(),
                            entry_addresses: Vec::new(),
                            os_icon: None,
                        },
                        is_switch: false,
                        section: AddressSection::None,
                        version_follows: false,
                    });
                }
                continue;
            }
        }
        let Some(draft) = &mut current else {
            continue;
        };
        let version = lower
            .split_once(':')
            .and_then(|(field, value)| (field.trim() == "version").then_some(value.trim()));
        let version_line = version.or_else(|| draft.version_follows.then_some(lower.as_str()));
        if let Some(version) = version_line.filter(|line| !line.is_empty()) {
            let icon = if version.starts_with("cisco")
                && (version.contains("nx-os") || version.contains("nexus operating system"))
            {
                Some("os_cisco_nxos")
            } else if version.starts_with("cisco")
                && (version.contains("ios software")
                    || version.contains("ios xe")
                    || version.starts_with("cisco internetwork operating system"))
            {
                Some("os_cisco_ios")
            } else {
                None
            };
            if let Some(icon) = icon {
                draft.row.os_icon = Some(icon.into());
            }
        }
        if !lower.is_empty() {
            draft.version_follows = version == Some("");
        }
        if draft.row.os_icon.is_none()
            && lower.split_once(':').is_some_and(|(field, value)| {
                field.trim() == "platform" && value.trim_start().starts_with("cisco")
            })
        {
            draft.row.os_icon = Some("os_cisco_switch".into());
        }
        if let Some((_, caps)) = lower.split_once("capabilities:") {
            draft.is_switch = caps
                .split(|c: char| c == ',' || c.is_ascii_whitespace())
                .any(|cap| matches!(cap, "switch" | "s"));
            draft.section = AddressSection::None;
        } else if lower.starts_with("management address") || lower.starts_with("mgmt address") {
            draft.section = AddressSection::Management;
        } else if lower.starts_with("entry address") || lower.starts_with("interface address") {
            draft.section = AddressSection::Entry;
        } else if let Some((field, value)) = line.split_once(':') {
            if matches!(
                field.trim().to_ascii_lowercase().as_str(),
                "ip address" | "ipv4 address" | "ipv6 address" | "ip" | "ipv4" | "ipv6"
            ) {
                let addresses = match draft.section {
                    AddressSection::Management => &mut draft.row.management_addresses,
                    AddressSection::Entry => &mut draft.row.entry_addresses,
                    AddressSection::None => continue,
                };
                if let Some(ip) = advertised_address(value).filter(|ip| !addresses.contains(ip)) {
                    if addresses.len() == MAX_ADDRESSES {
                        return Err(CdpParseError::OutputLimit);
                    }
                    addresses.push(ip);
                }
            } else if !field.trim().is_empty() {
                draft.section = AddressSection::None;
            }
        }
    }
    append_switch(&mut switches, current)?;
    if !saw_record && !saw_explicit_empty {
        return Err(CdpParseError::UnrecognizedOutput);
    }
    Ok(switches)
}

/// Read only text provided by the caller. Never opens a connection or writes inventory.
pub fn parse_detailed_switches(input: &str) -> Result<Vec<CdpSwitch>, CdpParseError> {
    let result = parse_transcript(input);
    match &result {
        Ok(switches) => tracing::debug!(switch_count = switches.len(), "Decoded CDP switch hints"),
        Err(error) => tracing::debug!(%error, "Could not decode CDP transcript"),
    }
    result
}

#[cfg(test)]
mod tests {
    use super::{parse_detailed_switches, CdpParseError};

    #[test]
    fn cdp_uses_version_and_platform_fields_not_device_labels() {
        let rows = parse_detailed_switches(
            "Device ID: nxos-label\nPlatform: cisco WS-C3750, Capabilities: Switch\nVersion :\nCisco IOS Software, C3750 Software\nDevice ID: ios-label\nPlatform: cisco N9K, Capabilities: Switch\nVersion : Cisco Nexus Operating System (NX-OS) Software\nDevice ID: generic\nPlatform: cisco Switch, Capabilities: Switch\nDevice ID: Cisco IOS Software\nPlatform: Other, Capabilities: Switch",
        )
        .unwrap();
        assert_eq!(
            rows.iter()
                .map(|row| row.os_icon.as_deref())
                .collect::<Vec<_>>(),
            [
                Some("os_cisco_ios"),
                Some("os_cisco_nxos"),
                Some("os_cisco_switch"),
                None
            ],
        );
    }

    #[test]
    fn preserves_multiple_advertised_addresses_and_omits_non_switches() {
        let input = "\
Device ID: named-switch.example
Entry address(es):
  IP address: 192.0.2.9
Platform: Cisco test, Capabilities: Router Switch IGMP
Interface: GigabitEthernet1/0/1, Port ID (outgoing port): GigabitEthernet1/0/24
Management address(es):
  IP address: 10.0.0.7
  IPv6 address: 2001:db8::70 (global unicast)
  IPv6 address: fe80::a (link-local)
  IPv6 address: ::ffff:10.0.0.7
Device ID: edge-phone
Entry address(es):
  IP address: 192.0.2.1
Platform: phone, Capabilities: Host Phone
Device ID: switch-no-address
Platform: test, Capabilities: S I
";
        let switches = parse_detailed_switches(input).unwrap();
        assert_eq!(switches.len(), 2);
        assert_eq!(switches[0].device_id, "named-switch.example");
        assert_eq!(
            switches[0].entry_addresses,
            ["192.0.2.9".parse::<std::net::IpAddr>().unwrap()]
        );
        assert_eq!(
            switches[0].management_addresses,
            [
                "10.0.0.7".parse::<std::net::IpAddr>().unwrap(),
                "2001:db8::70".parse().unwrap()
            ]
        );
        assert!(switches[1].entry_addresses.is_empty());
        assert!(switches[1].management_addresses.is_empty());
    }

    #[test]
    fn nxos_keeps_interface_addresses_separate_from_management_addresses() {
        // Synthetic addresses; follows Cisco's NX-OS CDP detail field layout.
        let input = "\
Device ID:lab-nexus(FAKE00001)
System Name: lab-nexus
Interface address(es):
  IPv4 Address: 192.0.2.22
Platform: Cisco Nexus, Capabilities: Switch IGMP Filtering
Interface: Ethernet1/4, Port ID (outgoing port): Ethernet1/12
Mgmt address(es):
  IPv4 Address: 198.51.100.41
";
        let rows = parse_detailed_switches(input).unwrap();
        assert_eq!(rows.len(), 1);
        assert_eq!(
            rows[0].entry_addresses,
            ["192.0.2.22".parse::<std::net::IpAddr>().unwrap()]
        );
        assert_eq!(
            rows[0].management_addresses,
            ["198.51.100.41".parse::<std::net::IpAddr>().unwrap()]
        );
    }

    #[test]
    fn refuses_pager_controls_errors_and_unrecognized_transcripts() {
        for input in ["Device ID: edge\n--More--", "Device ID: \u{1b}[2J"] {
            assert_eq!(
                parse_detailed_switches(input),
                Err(CdpParseError::TerminalOutput)
            );
        }
        assert_eq!(
            parse_detailed_switches("% Invalid input detected"),
            Err(CdpParseError::CommandRejected)
        );
        assert_eq!(
            parse_detailed_switches("not CDP output"),
            Err(CdpParseError::UnrecognizedOutput)
        );
        assert_eq!(
            parse_detailed_switches(&"x".repeat(super::MAX_TRANSCRIPT_BYTES + 1)),
            Err(CdpParseError::OutputLimit)
        );
        assert!(parse_detailed_switches("Total cdp entries displayed : 0")
            .unwrap()
            .is_empty());
    }
}
