//! Parse read-only Cisco CLI reports from the monitor's isolated SSH session.
use super::{CollectError, Counters};
use std::collections::BTreeMap;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum CiscoOs {
    Ios,
    IosXe,
    NxOs,
}

// No command is built from a device response, user input, or a local shell.
// The pager setting is scoped to the dedicated CLI session.
pub(super) const VERSION: &[u8] = b"show version\n";
const IOS_METRICS: &[u8] = b"show processes cpu | include CPU utilization\nshow memory\nshow interfaces | include line protocol|packets input|packets output\n";
pub(super) const IOS_XE_MEMORY: &[u8] = b"show platform software status control-processor brief\n";
const IOS_XE_METRICS: &[u8] = b"show processes cpu | include CPU utilization\nshow interfaces counters\nshow platform software status control-processor brief\n";
const NXOS_METRICS: &[u8] = b"show system resources\nshow interface counters\n";

impl CiscoOs {
    pub(super) fn detect(output: &[u8]) -> Result<Self, CollectError> {
        // Banners may use a legacy encoding. Keep ASCII report lines usable
        // without interpreting or displaying untrusted terminal data.
        let output = String::from_utf8_lossy(output);
        let mut os = None;
        for line in output.lines().map(str::trim) {
            if line.starts_with("Cisco Nexus Operating System (NX-OS) Software")
                || line.starts_with("Cisco NX-OS Software")
            {
                return Ok(Self::NxOs);
            }
            if line.starts_with("Cisco IOS XE Software")
                || line.starts_with("Cisco IOS-XE Software")
            {
                os = Some(Self::IosXe);
            } else if os.is_none()
                && (line.starts_with("Cisco IOS Software")
                    || line.starts_with("Cisco Internetwork Operating System Software"))
            {
                os = Some(Self::Ios);
            }
        }
        os.ok_or(CollectError::CiscoVersionUnknown)
    }

    pub(super) fn script(self) -> &'static [u8] {
        match self {
            Self::Ios => IOS_METRICS,
            Self::IosXe => IOS_XE_METRICS,
            Self::NxOs => NXOS_METRICS,
        }
    }

    pub(super) fn parse(self, output: &[u8]) -> Result<Counters, CollectError> {
        let output = String::from_utf8_lossy(output);
        let (cpu, memory, interfaces) = match self {
            Self::Ios | Self::IosXe => (
                output.lines().find_map(|line| {
                    let (label, rest) = line.split_once(':')?;
                    if !label
                        .trim()
                        .eq_ignore_ascii_case("CPU utilization for five seconds")
                    {
                        return None;
                    }
                    percent(rest.trim().split_once('%')?.0)
                }),
                if self == Self::IosXe {
                    ios_xe_memory(&output).or_else(|| output.lines().find_map(ios_memory))
                } else {
                    output.lines().find_map(ios_memory)
                },
                {
                    let counters = table_interfaces(&output);
                    if counters.is_empty() {
                        ios_interfaces(&output)
                    } else {
                        counters
                    }
                },
            ),
            Self::NxOs => (
                output.lines().find_map(|line| {
                    let (key, values) = line.trim().split_once(':')?;
                    // Ignore per-core rows; the total is the first unqualified CPU states row.
                    if key.trim() != "CPU states" {
                        return None;
                    }
                    values.split(',').find_map(|value| {
                        let idle = value.trim().strip_suffix("% idle")?.trim();
                        percent(idle).map(|idle| 100.0 - idle)
                    })
                }),
                output.lines().find_map(nx_memory),
                table_interfaces(&output),
            ),
        };
        if cpu.is_none() && memory.is_none() && interfaces.is_empty() {
            if output.lines().any(|line| {
                let line = line.trim().to_ascii_lowercase();
                line.starts_with("% invalid")
                    || line.starts_with("% authorization")
                    || line.starts_with("% incomplete")
                    || line.contains("permission denied")
            }) {
                return Err(CollectError::CiscoCommandsUnavailable);
            }
            return Err(CollectError::InvalidMetrics);
        }
        let (total_memory, available_memory) = memory.unwrap_or_default();
        Ok(Counters {
            total_cpu: 0,
            idle_cpu: 0,
            cpu_percent: cpu,
            cores: 0,
            total_memory,
            available_memory,
            interfaces,
        })
    }
}

fn percent(number: &str) -> Option<f64> {
    let number = number.trim().parse().ok()?;
    (0.0..=100.0).contains(&number).then_some(number)
}

fn number(token: &str) -> Option<u64> {
    let token = token.trim_end_matches([',', ';']);
    if token.contains(',') {
        let mut groups = token.split(',');
        let head = groups.next()?;
        if head.is_empty() || head.len() > 3 || !groups.all(|group| group.len() == 3) {
            return None;
        }
        token.replace(',', "").parse().ok()
    } else {
        token.parse().ok()
    }
}

fn memory(total: u64, free: u64) -> Option<(u64, u64)> {
    (total > 0 && free <= total).then_some((total, free))
}

fn ios_memory(line: &str) -> Option<(u64, u64)> {
    let mut columns = line.split_whitespace();
    if columns.next()? != "Processor" {
        return None;
    }
    if line.trim().starts_with("Processor Pool Total:") {
        let body = line.trim().strip_prefix("Processor Pool Total:")?;
        let total = number(body.split_whitespace().next()?)?;
        let free = number(body.split_once("Free:")?.1.split_whitespace().next()?)?;
        return memory(total, free);
    }
    let head = columns.next()?.trim_start_matches("0x");
    if head.is_empty() || !head.bytes().all(|byte| byte.is_ascii_hexdigit()) {
        return None;
    }
    let total = number(columns.next()?)?;
    let used = number(columns.next()?)?;
    let free = number(columns.next()?)?;
    (used <= total).then_some(())?;
    memory(total, free)
}

fn route_processor_slot(token: &str) -> bool {
    let slot = token.split_once('-').map_or(token, |(member, slot)| {
        if !member.is_empty() && member.bytes().all(|byte| byte.is_ascii_digit()) {
            slot
        } else {
            ""
        }
    });
    slot.strip_prefix("RP")
        .or_else(|| slot.strip_prefix('R'))
        .is_some_and(|index| !index.is_empty() && index.bytes().all(|byte| byte.is_ascii_digit()))
}

fn ios_xe_memory(output: &str) -> Option<(u64, u64)> {
    let mut memory_section = false;
    let mut slots = BTreeMap::new();
    for line in output.lines().map(str::trim) {
        if line.eq_ignore_ascii_case("Memory (kB)") {
            memory_section = true;
            continue;
        }
        if !memory_section {
            continue;
        }
        if line.starts_with("CPU Utilization") || line.starts_with("Load Average") {
            break;
        }
        let mut fields = line.split_whitespace();
        let Some(slot) = fields.next().filter(|slot| route_processor_slot(slot)) else {
            continue;
        };
        let _status = fields.next();
        let (Some(total), Some(used)) = (
            fields.next().and_then(number),
            fields.next().and_then(number),
        ) else {
            continue;
        };
        if let Some(free) = total.checked_sub(used).filter(|_| total > 0) {
            slots.insert(slot, (total, free));
        }
    }
    let (total, free) =
        slots
            .into_values()
            .try_fold((0u64, 0u64), |(total, free), (slot_total, slot_free)| {
                Some((total.checked_add(slot_total)?, free.checked_add(slot_free)?))
            })?;
    memory(total.checked_mul(1024)?, free.checked_mul(1024)?)
}

fn nx_memory(line: &str) -> Option<(u64, u64)> {
    let (key, values) = line.trim().split_once(':')?;
    if key.trim() != "Memory usage" {
        return None;
    }
    let fields = values.split(',').map(str::trim);
    let value = |needle: &str| {
        fields.clone().find_map(|field| {
            let quantity = field.strip_suffix(needle)?.trim();
            let unit = quantity.as_bytes().last().copied()?;
            let (value, multiplier) = match unit {
                b'K' | b'k' => (&quantity[..quantity.len() - 1], 1024),
                b'M' | b'm' => (&quantity[..quantity.len() - 1], 1024 * 1024),
                _ => (quantity, 1),
            };
            number(value.trim())?.checked_mul(multiplier)
        })
    };
    memory(value(" total")?, value(" free")?)
}

fn physical_port(port: &str) -> bool {
    let Some(index) = port.find(|c: char| c.is_ascii_digit()) else {
        return false;
    };
    let (kind, address) = port.split_at(index);
    [
        "Eth",
        "Et",
        "Fa",
        "Gi",
        "Te",
        "Twe",
        "Two",
        "Fi",
        "Fo",
        "Fifty",
        "Hu",
        "FourHu",
        "Ethernet",
        "FastEthernet",
        "GigabitEthernet",
        "TenGigabitEthernet",
        "TwentyFiveGigE",
        "TwoGigabitEthernet",
        "FiveGigabitEthernet",
        "FortyGigabitEthernet",
        "HundredGigE",
        "HundredGigabitEthernet",
        "FourHundredGigE",
        "FiftyGigE",
    ]
    .contains(&kind)
        && !address.ends_with('/')
        && address
            .bytes()
            .all(|byte| byte.is_ascii_digit() || byte == b'/')
}

type Ports = BTreeMap<String, (Option<u64>, Option<u64>)>;

/// Keep only report fields used by the collector, not the surrounding PTY
/// output. In particular, a verbose interface report cannot crowd out CPU
/// and memory just because the device ignored a CLI output filter.
pub(super) fn report_line_relevant(line: &[u8]) -> bool {
    let line = line.trim_ascii();
    let first = line
        .split(|byte| byte.is_ascii_whitespace())
        .next()
        .unwrap_or_default();
    if std::str::from_utf8(first)
        .is_ok_and(|value| physical_port(value) || route_processor_slot(value))
    {
        return true;
    }
    [
        b"Cisco ".as_slice(),
        b"CPU ",
        b"Memory usage",
        b"Memory (kB)",
        b"Load Average",
        b"Processor ",
        b"Port ",
        b"% ",
    ]
    .iter()
    .any(|prefix| line.starts_with(prefix))
        || [
            b" packets input, ".as_slice(),
            b" packets output, ",
            b"permission denied",
        ]
        .iter()
        .any(|field| {
            line.windows(field.len())
                .any(|part| part.eq_ignore_ascii_case(field))
        })
}

fn paired(ports: Ports) -> BTreeMap<String, (u64, u64)> {
    ports
        .into_iter()
        .filter_map(|(name, (rx, tx))| Some((name, (rx?, tx?))))
        .collect()
}

fn ios_interfaces(output: &str) -> BTreeMap<String, (u64, u64)> {
    let mut current = None;
    let mut ports = Ports::new();
    for line in output.lines() {
        if let Some((name, _)) = line
            .split_once(" is ")
            .filter(|_| line.contains("line protocol"))
        {
            current = physical_port(name).then_some(name);
            continue;
        }
        let Some(name) = current else { continue };
        for (marker, input) in [(" packets input, ", true), (" packets output, ", false)] {
            if let Some(value) = line
                .trim()
                .split_once(marker)
                .and_then(|(_, rest)| rest.split_once(" bytes"))
                .and_then(|(value, _)| number(value))
            {
                let slot = ports.entry(name.to_owned()).or_default();
                if input {
                    slot.0 = Some(value)
                } else {
                    slot.1 = Some(value)
                }
            }
        }
    }
    paired(ports)
}

fn table_interfaces(output: &str) -> BTreeMap<String, (u64, u64)> {
    let mut column = None;
    let mut ports = Ports::new();
    for line in output.lines() {
        let mut fields = line.split_whitespace();
        let Some(port) = fields.next() else { continue };
        if port == "Port" {
            column = match fields.next() {
                Some("InOctets") => Some(true),
                Some("OutOctets") => Some(false),
                _ => None,
            };
            continue;
        }
        if let (true, Some(input), Some(value)) =
            (physical_port(port), column, fields.next().and_then(number))
        {
            let slot = ports.entry(port.to_owned()).or_default();
            if input {
                slot.0 = Some(value)
            } else {
                slot.1 = Some(value)
            }
        }
    }
    paired(ports)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::terminal_resources::Reading;
    use std::time::{Duration, Instant};

    #[test]
    fn show_version_selects_only_recognized_cisco_dialects() {
        assert_eq!(
            CiscoOs::detect(b"switch#show version\r\nCisco IOS Software, C2960 Software\r\n"),
            Ok(CiscoOs::Ios)
        );
        assert_eq!(
            CiscoOs::detect(
                b"Cisco IOS Software, old identifier\nCisco IOS XE Software, Version 17.12\n"
            ),
            Ok(CiscoOs::IosXe)
        );
        assert_eq!(
            CiscoOs::detect(b"Cisco Nexus Operating System (NX-OS) Software\n"),
            Ok(CiscoOs::NxOs)
        );
        assert_eq!(
            CiscoOs::detect(b"Cisco IOS XR Software\n"),
            Err(CollectError::CiscoVersionUnknown)
        );
        assert_eq!(
            CiscoOs::detect(b"Unrelated host banner mentions Cisco IOS Software\n"),
            Err(CollectError::CiscoVersionUnknown)
        );
        assert_ne!(CiscoOs::NxOs.script(), CiscoOs::IosXe.script());
        for script in [VERSION, IOS_METRICS, NXOS_METRICS] {
            assert!(script.starts_with(b"show "));
            assert!(!script.windows(4).any(|word| word == b"exit"));
            assert!(script.ends_with(b"\n"));
        }
    }

    #[test]
    fn cisco_collector_identifies_before_metrics_and_reuses_only_the_typed_dialect() {
        let mut commands = Vec::new();
        let mut detected = None;
        let (_, reading) = super::super::collect_cisco_from(&mut detected, |script| {
            commands.push(script);
            Ok(if script == VERSION {
                b"Cisco Nexus Operating System (NX-OS) Software".to_vec()
            } else {
                b"CPU states: 3% user, 1% kernel, 96% idle".to_vec()
            })
        })
        .unwrap();
        assert_eq!(commands, [VERSION, NXOS_METRICS]);
        assert_eq!(reading.cpu_percent, Some(4.0));
        commands.clear();
        super::super::collect_cisco_from(&mut detected, |script| {
            commands.push(script);
            Ok(b"CPU states: 3% user, 1% kernel, 96% idle".to_vec())
        })
        .unwrap();
        assert_eq!(commands, [NXOS_METRICS]);
        commands.clear();
        assert!(super::super::collect_cisco_from(&mut None, |script| {
            commands.push(script);
            Ok(b"Unrecognized software".to_vec())
        })
        .is_err());
        assert_eq!(commands, [VERSION]);
    }

    #[test]
    fn ios_xe_platform_memory_counts_only_distinct_route_processors_in_the_memory_table() {
        let report = "Load Average\r\n 1-RP0 Healthy 0.3 0.4 0.5\r\nMemory (kB)\r\n Slot Status Total Used (Pct) Free (Pct) Committed (Pct)\r\n 1-RP0 Healthy 8192 2048 (25%) 6144 (75%) 5462 (66%)\r\n 2-RP0 Healthy 4096 1024 (25%) 3072 (75%) 2048 (50%)\r\n 2-RP0 Healthy 4096 1024 (25%) 3072 (75%) 2048 (50%)\r\n 3-RP0 Warning 1024 2048 (200%) 0 (0%) 0 (0%)\r\n CPU Utilization\r\n 1-RP0 Healthy 1000 1 2 3\r\n";
        let counters = CiscoOs::IosXe.parse(report.as_bytes()).unwrap();
        assert_eq!(counters.total_memory, 12288 * 1024);
        assert_eq!(counters.available_memory, 9216 * 1024);
    }

    #[test]
    fn ios_xe_reads_ascii_metrics_alongside_legacy_encoded_output() {
        assert_eq!(
            CiscoOs::detect(b"Banner \xff\r\nCisco IOS XE Software, Version 16.12\r\n"),
            Ok(CiscoOs::IosXe),
        );
        let counters = CiscoOs::IosXe
            .parse(b"Switch output \xff\r\nCPU Utilization for five seconds : 11%/1%; one minute: 5%\r\n")
            .unwrap();
        assert_eq!(counters.cpu_percent, Some(11.0));
    }

    #[test]
    fn ios_and_ios_xe_use_processor_pool_and_physical_port_counters() {
        let output = b"CPU utilization for five seconds: 11%/1%; one minute: 5%; five minutes: 3%\r\nProcessor 00AA 2000 700 1300 1000 950\r\nGigabitEthernet1/0/1 is up, line protocol is up\r\n  4 packets input, 1,100 bytes, 0 no buffer\r\n  3 packets output, 800 bytes, 0 underruns\r\nPort-channel1 is up, line protocol is up\r\n  4 packets input, 1100 bytes\r\n  3 packets output, 800 bytes\r\nGigabitEthernet1/0/1.10 is up, line protocol is up\r\n  4 packets input, 1100 bytes\r\n  3 packets output, 800 bytes\r\n";
        for os in [CiscoOs::Ios, CiscoOs::IosXe] {
            let counters = os.parse(output).unwrap();
            assert_eq!(counters.cpu_percent, Some(11.0));
            assert_eq!(
                (counters.total_memory, counters.available_memory),
                (2000, 1300)
            );
            assert_eq!(
                counters.interfaces,
                BTreeMap::from([("GigabitEthernet1/0/1".into(), (1100, 800))])
            );
        }
    }

    #[test]
    fn nxos_uses_aggregate_idle_and_rejects_double_counting_and_reset_rates() {
        let output = b"CPU states  : 10.1% user, 12.9% kernel, 77.0% idle\nMemory usage: 8248484K total, 3381644K used, 4866840K free\nPort InOctets InUcastPkts\nEth1/1 11200 18\nPo1 11200 18\nEth1/2 5 1\nPort InMcastPkts InBcastPkts\nEth1/1 100 200\nPort OutOctets OutUcastPkts\nEth1/1 350 12\nPo1 350 12\n";
        let old = CiscoOs::NxOs.parse(output).unwrap();
        assert_eq!(old.cpu_percent, Some(23.0));
        assert_eq!(old.available_memory, 4_866_840 * 1024);
        assert_eq!(
            old.interfaces,
            BTreeMap::from([("Eth1/1".into(), (11200, 350))])
        );
        let at = Instant::now();
        let mut new = CiscoOs::NxOs.parse(output).unwrap();
        new.interfaces.insert("Eth1/1".into(), (11300, 550));
        assert_eq!(Reading::between(None, at, &old).network, None);
        let baseline = (at, old);
        let second = at + Duration::from_secs(2);
        assert_eq!(
            Reading::between(Some(&baseline), second, &new).network,
            Some((50.0, 100.0))
        );
        new.interfaces.insert("Eth1/1".into(), (500, 550));
        assert_eq!(
            Reading::between(Some(&baseline), second, &new).network,
            None
        );
    }

    #[test]
    fn authorization_errors_and_partial_reports_never_invent_metrics() {
        assert!(matches!(
            CiscoOs::Ios.parse(b"% Authorization failed.\n"),
            Err(CollectError::CiscoCommandsUnavailable)
        ));
        let cpu = CiscoOs::Ios
            .parse(b"CPU utilization for five seconds: 5%/0%;\n")
            .unwrap();
        assert_eq!(cpu.total_memory, 0);
        assert!(cpu.interfaces.is_empty());
        assert!(CiscoOs::NxOs
            .parse(b"Memory usage: 10K total, 2K used, 11K free\n")
            .is_err());
    }
}
