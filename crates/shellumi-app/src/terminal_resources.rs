//! Host metrics, OS detection, and explicit saved-history reads over separate SSH channels.
mod background;
mod cisco;
use background::BackgroundMonitor;
mod host_history;
use crate::{HostState, SavedHost, SessionKind, Shellumi};
use cisco::CiscoOs;
use gpui::{div, px, Context, Div, ParentElement, SharedString, Styled};
pub(crate) use host_history::HostHistoryResult;
use shellumi_core::{connection::ConnectionPlan, SshDestination};
use shellumi_ui::{
    components::{
        action_icon::ActionIcon,
        button::{AppButton, AppTooltip, ButtonSize, ButtonVariant},
    },
    theme,
};
use std::{
    collections::{BTreeMap, HashSet, VecDeque},
    io::Read,
    process::Stdio,
    sync::{
        atomic::{AtomicBool, AtomicU8, Ordering},
        Arc,
    },
    time::{Duration, Instant},
};

const MAX_HISTORY: usize = 20;
const MAX_OUTPUT: usize = 128 * 1024;
const PROBE_TIMEOUT: Duration = Duration::from_secs(8);
const CISCO_PROBE_TIMEOUT: Duration = Duration::from_secs(12);
const CISCO_MAX_OUTPUT: usize = 1024 * 1024;
const CISCO_MIN_INTERVAL: Duration = Duration::from_secs(30);
const SSH_READINESS_RECHECK: Duration = Duration::from_millis(500);
const HOST_PROBE: &str = concat!(
    r#"LC_ALL=C; export LC_ALL; case "$(uname -s)" in "#,
    r#"Linux) printf 'shellumi-linux-v1\n'; cat /proc/stat && printf '\n--memory--\n' && cat /proc/meminfo && printf '\n--network--\n' && cat /proc/net/dev;; "#,
    r#"Darwin) printf 'shellumi-darwin-v1\n'; /usr/sbin/sysctl -n hw.memsize hw.logicalcpu && printf '\n--top--\n' && /usr/bin/top -l 2 -s 1 -n 0 && printf '\n--network--\n' && /usr/sbin/netstat -ibn;; "#,
    r#"*) printf 'unsupported\n';; esac"#,
);
const MAX_LOGO_OUTPUT: usize = 4 * 1024;
const MAX_LOGO_CACHE: usize = 128;
const OS_PROBE: &str = concat!(
    r#"kernel=$(uname -s 2>/dev/null) || exit 1; printf 'shellumi-os-v1\n%s\n' "$kernel"; "#,
    r#"if [ "$kernel" = Linux ] && [ -r /etc/os-release ]; then cat /etc/os-release; fi"#
);

/// A private, randomly named socket belongs to one visible SSH terminal.
/// Metrics may attach to this authenticated session, never authenticate again.
#[derive(Clone)]
pub(crate) struct MonitorSocket {
    _directory: Arc<tempfile::TempDir>,
    path: String,
}

impl MonitorSocket {
    #[cfg(unix)]
    pub(crate) fn prepare(plan: &ConnectionPlan) -> Option<Self> {
        if plan.jump_host.is_some() {
            return None;
        }
        // Keep AF_UNIX paths short (macOS allows roughly 104 bytes).
        use std::os::unix::fs::PermissionsExt;
        let directory = match tempfile::Builder::new()
            .prefix("sm-")
            .permissions(std::fs::Permissions::from_mode(0o700))
            .tempdir_in("/tmp")
        {
            Ok(directory) => directory,
            Err(error) => {
                tracing::warn!(kind = ?error.kind(), "Cannot prepare private SSH monitoring socket");
                return None;
            }
        };
        let path = directory.path().join("ssh");
        Some(Self {
            path: path.to_str()?.to_owned(),
            _directory: Arc::new(directory),
        })
    }

    #[cfg(not(unix))]
    pub(crate) fn prepare(_: &ConnectionPlan) -> Option<Self> {
        None
    }

    pub(crate) fn foreground_args(&self, arguments: &mut Vec<String>) {
        arguments.splice(
            0..0,
            [
                "-S".into(),
                self.path.clone(),
                "-o".into(),
                "ControlMaster=yes".into(),
                "-o".into(),
                "ControlPersist=no".into(),
            ],
        );
    }

    fn probe_args(&self, destination: &SshDestination) -> Arc<[String]> {
        // OpenSSH otherwise falls back to a fresh network connection when the
        // control socket disappears. This local command terminates that path
        // before any network I/O (including DNS) or credential interaction.
        let mut arguments: Vec<String> = [
            "-F",
            "none",
            "-T",
            "-o",
            "BatchMode=yes",
            "-o",
            "ControlMaster=no",
            "-o",
            "ClearAllForwardings=yes",
            "-o",
            "ProxyCommand=/usr/bin/false",
        ]
        .into_iter()
        .map(str::to_owned)
        .collect();
        arguments.extend(["-S".into(), self.path.clone()]);
        arguments.extend(destination.openssh_arguments().into_iter().map(|arg| {
            if arg == "StrictHostKeyChecking=ask" {
                "StrictHostKeyChecking=yes".into()
            } else {
                arg
            }
        }));
        arguments.into()
    }
}

// A single authenticated SSH pane may share only one auxiliary operation at
// a time. Once the server refuses an additional channel, neither consumer
// (graphs or automatic logo) retries on this particular SSH session.
#[derive(Clone, Debug, Default)]
struct AdjunctGate(Arc<AtomicU8>);

impl PartialEq for AdjunctGate {
    fn eq(&self, other: &Self) -> bool {
        Arc::ptr_eq(&self.0, &other.0)
    }
}

impl Eq for AdjunctGate {}

const ADJUNCT_IDLE: u8 = 0;
const ADJUNCT_RUNNING: u8 = 1;
const ADJUNCT_REFUSED: u8 = 2;

struct AdjunctPermit<'a>(&'a AdjunctGate);

impl Drop for AdjunctPermit<'_> {
    fn drop(&mut self) {
        let _ = self.0 .0.compare_exchange(
            ADJUNCT_RUNNING,
            ADJUNCT_IDLE,
            Ordering::AcqRel,
            Ordering::Acquire,
        );
    }
}

impl AdjunctGate {
    fn refusal_latched(&self) -> bool {
        self.0.load(Ordering::Acquire) == ADJUNCT_REFUSED
    }

    fn run<T>(
        &self,
        cancel: &AtomicBool,
        operation: impl FnOnce() -> Result<T, CollectError>,
    ) -> Result<T, CollectError> {
        if cancel.load(Ordering::Relaxed) {
            return Err(CollectError::Cancelled);
        }
        let _permit = match self.0.compare_exchange(
            ADJUNCT_IDLE,
            ADJUNCT_RUNNING,
            Ordering::AcqRel,
            Ordering::Acquire,
        ) {
            Ok(_) => AdjunctPermit(self),
            Err(ADJUNCT_REFUSED) => return Err(CollectError::AdjunctRefused),
            Err(_) => return Err(CollectError::AdjunctBusy),
        };
        let result = operation();
        if matches!(&result, Err(CollectError::AdjunctRefused)) {
            self.0.store(ADJUNCT_REFUSED, Ordering::Release);
        }
        result
    }
}

#[derive(Clone)]
struct TerminalPlan {
    adjunct: AdjunctGate,
    args: Result<Arc<[String]>, CollectError>,
    background: Option<Result<BackgroundProbe, CollectError>>,
    separate_opt_in: Option<SeparateMonitorOptIn>,
    saved_destination: SshDestination,
    host_revision: u64,
    socket: Option<MonitorSocket>,
    vault: String,
}

/// A launch snapshot for this pane only. An explicit click is required to
/// construct its unattended probe; disabling monitoring never starts a login.
#[derive(Clone)]
struct SeparateMonitorOptIn {
    pending_plan: Option<Box<ConnectionPlan>>,
    vault_generation: u64,
}

impl SeparateMonitorOptIn {
    fn new(
        plan: &ConnectionPlan,
        monitoring_enabled: bool,
        has_shared_socket: bool,
        separate_configured: bool,
        vault_generation: u64,
    ) -> Option<Self> {
        if !monitoring_enabled
            || has_shared_socket
            || separate_configured
            || plan.jump_host.is_some()
            || plan.authentication_options.iter().any(|(key, value)| {
                key == "PreferredAuthentications"
                    && value != "publickey"
                    && !plan.uses_vault_password()
            })
        {
            return None;
        }
        Some(Self {
            pending_plan: Some(Box::new(plan.clone())),
            vault_generation,
        })
    }

    fn can_accept(&self, vault_generation: u64) -> bool {
        self.vault_generation == vault_generation && self.pending_plan.is_some()
    }

    fn accept(&mut self, vault_generation: u64) -> Option<Result<BackgroundProbe, CollectError>> {
        if !self.can_accept(vault_generation) {
            return None;
        }
        self.pending_plan.take().map(|plan| background_probe(&plan))
    }
}

#[derive(Clone, Eq, PartialEq)]
struct BackgroundProbe {
    args: Arc<[String]>,
    environment: Arc<[(String, String)]>,
    vault_plan: Option<Box<ConnectionPlan>>,
}

impl BackgroundProbe {
    fn process_credentials(
        &self,
        cancel: &AtomicBool,
    ) -> Result<Option<crate::askpass::ProcessCredentials>, CollectError> {
        if cancel.load(Ordering::Acquire) {
            return Err(CollectError::Cancelled);
        }
        self.vault_plan
            .as_ref()
            .map(|plan| {
                crate::askpass::process_credentials(plan)
                    .map_err(|_| CollectError::BackgroundAuthentication)
            })
            .transpose()
    }
}

impl std::fmt::Debug for BackgroundProbe {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("BackgroundProbe")
            .finish_non_exhaustive()
    }
}

#[derive(Clone, Eq, PartialEq)]
struct LogoKey {
    adjunct: AdjunctGate,
    vault: String,
    host: i64,
    saved_destination: SshDestination,
    host_revision: u64,
    args: Arc<[String]>,
}

#[derive(Default)]
struct LogoDetection {
    vault: Option<String>,
    cached: VecDeque<(LogoKey, Option<&'static str>)>,
    in_flight: Option<(LogoKey, u64, Arc<AtomicBool>)>,
}

impl LogoDetection {
    fn cancel_in_flight(&mut self) {
        if let Some((_, _, cancel)) = self.in_flight.take() {
            cancel.store(true, Ordering::Relaxed);
        }
    }
}

impl Drop for LogoDetection {
    fn drop(&mut self) {
        self.cancel_in_flight();
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
struct Scope {
    adjunct: AdjunctGate,
    vault: String,
    vault_generation: u64,
    host: i64,
    host_revision: u64,
    interval: Duration,
    cisco: bool,
    args: Result<Arc<[String]>, CollectError>,
    background: Option<Result<BackgroundProbe, CollectError>>,
}

#[derive(Default)]
pub(crate) struct TerminalResources {
    plans: BTreeMap<u64, TerminalPlan>,
    logos: LogoDetection,
    panes: BTreeMap<u64, PaneMonitor>,
    history: Option<host_history::HostHistoryRequest>,
}

impl TerminalResources {
    fn retain_visible_scopes(&mut self, desired: &BTreeMap<u64, Scope>) {
        self.panes
            .retain(|id, monitor| desired.get(id) == Some(&monitor.scope));
    }
}

struct PaneMonitor {
    scope: Scope,
    cancel: Option<Arc<AtomicBool>>,
    previous: Option<(Instant, Counters)>,
    history: VecDeque<Reading>,
    last_sample: Option<Instant>,
    status: Option<&'static str>,
    failures: u32,
    cisco_os: Option<CiscoOs>,
}

impl PaneMonitor {
    fn new(scope: Scope) -> Self {
        Self {
            scope,
            cancel: None,
            previous: None,
            history: VecDeque::new(),
            last_sample: None,
            status: None,
            failures: 0,
            cisco_os: None,
        }
    }
}

fn monitor_next_poll(interval: Duration, status: Option<CollectError>, failures: u32) -> Duration {
    if status == Some(CollectError::AwaitingSsh) {
        SSH_READINESS_RECHECK
    } else {
        interval.saturating_mul(1 << failures.min(4))
    }
}

impl Drop for PaneMonitor {
    fn drop(&mut self) {
        if let Some(cancel) = &self.cancel {
            cancel.store(true, Ordering::Relaxed);
        }
    }
}

#[derive(Debug)]
struct Counters {
    total_cpu: u64,
    idle_cpu: u64,
    cpu_percent: Option<f64>,
    cores: usize,
    total_memory: u64,
    available_memory: u64,
    interfaces: BTreeMap<String, (u64, u64)>,
}

#[derive(Clone, Copy)]
struct Reading {
    cpu: Option<f64>,
    cores: usize,
    memory_used: u64,
    memory_total: u64,
    network: Option<(f64, f64)>,
    interfaces: usize,
}

impl Reading {
    fn between(old: Option<&(Instant, Counters)>, now: Instant, new: &Counters) -> Self {
        let cpu = new.cpu_percent.or_else(|| {
            old.and_then(|(_, old)| {
                let total = new.total_cpu.checked_sub(old.total_cpu)?;
                let idle = new.idle_cpu.checked_sub(old.idle_cpu)?;
                (total > 0 && idle <= total).then(|| 100.0 * (total - idle) as f64 / total as f64)
            })
        });
        let network = old.and_then(|(at, old)| {
            let elapsed = now.duration_since(*at).as_secs_f64();
            if elapsed <= 0.0 {
                return None;
            }
            let mut sum = (0.0, 0.0);
            let mut matched = false;
            for (name, &(rx, tx)) in &new.interfaces {
                if let Some(&(old_rx, old_tx)) = old.interfaces.get(name) {
                    if let (Some(rx), Some(tx)) = (rx.checked_sub(old_rx), tx.checked_sub(old_tx)) {
                        matched = true;
                        sum.0 += rx as f64 / elapsed;
                        sum.1 += tx as f64 / elapsed;
                    }
                }
            }
            matched.then_some(sum)
        });
        Self {
            cpu,
            cores: new.cores,
            memory_used: new.total_memory.saturating_sub(new.available_memory),
            memory_total: new.total_memory,
            network,
            interfaces: new.interfaces.len(),
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum CollectError {
    Unsupported,
    Connection,
    InvalidMetrics,
    BackgroundOutputLimit,
    RemoteCommand,
    AdjunctRefused,
    AdjunctBusy,
    AwaitingSsh,
    UnsupportedPlatform,
    CiscoNeedsSeparateSession,
    CiscoVersionUnknown,
    CiscoCommandsUnavailable,
    BackgroundAuthentication,
    BackgroundRouteUnsupported,
    SharedChannelUnavailable,
    Timeout,
    Cancelled,
}

impl CollectError {
    fn message(self) -> &'static str {
        match self {
            Self::Unsupported => {
                "Metrics require a supported direct SSH host. Password sessions need SSH connection sharing."
            }
            Self::Connection => {
                "Metrics could not open an SSH channel. Check that the terminal is connected and host trust is established."
            }
            Self::InvalidMetrics => "The host did not return recognized resource counters. Retrying.",
            Self::BackgroundOutputLimit => "The SSH monitor received too much output. Monitoring stopped for this terminal.",
            Self::RemoteCommand => "The host did not accept a noninteractive SSH command channel.",
            Self::AdjunctRefused => "This SSH session refused an extra channel. Monitoring stopped for this terminal.",
            Self::AdjunctBusy => "Waiting for the other SSH probe.",
            Self::AwaitingSsh => "Waiting for the terminal to finish SSH authentication.",
            Self::UnsupportedPlatform => "The host did not report a supported Linux or macOS shell. For a Cisco device, select its Cisco host icon and reconnect.",
            Self::CiscoNeedsSeparateSession => "Cisco monitoring needs a separate SSH connection. Enable it in the host’s Advanced Settings and reconnect.",
            Self::CiscoVersionUnknown => "The switch did not return a recognized IOS, IOS XE or NX-OS show version report.",
            Self::CiscoCommandsUnavailable => "The switch did not allow the read-only resource commands for this account.",
            Self::SharedChannelUnavailable => "This SSH client cannot reuse the session. Enable separate SSH monitoring in the host’s Advanced Settings and reconnect.",
            Self::BackgroundRouteUnsupported => "Separate SSH monitoring requires a direct saved SSH host, without a jump host.",
            Self::BackgroundAuthentication => "Background SSH sign-in failed. Check the host’s saved sign-in method and trust.",
            Self::Timeout => "Metrics request timed out.",
            Self::Cancelled => "Metrics request stopped.",
        }
    }
}

trait Collector {
    fn command(&self) -> &'static str;
    fn parse(&self, output: &[u8]) -> Result<Counters, CollectError>;
}

struct PosixMetrics;

impl Collector for PosixMetrics {
    fn command(&self) -> &'static str {
        HOST_PROBE
    }

    fn parse(&self, output: &[u8]) -> Result<Counters, CollectError> {
        let invalid = CollectError::InvalidMetrics;
        if output.starts_with(b"shellumi-darwin-v1\n") {
            let output = std::str::from_utf8(output).map_err(|_| invalid)?;
            return darwin_counters(output).ok_or(invalid);
        }
        let output = output
            .strip_prefix(b"shellumi-linux-v1\n")
            .ok_or(CollectError::UnsupportedPlatform)?;
        let output = std::str::from_utf8(output).map_err(|_| invalid)?;
        let (stat, rest) = output.split_once("\n--memory--\n").ok_or(invalid)?;
        let (memory, network) = rest.split_once("\n--network--\n").ok_or(invalid)?;
        let cpu = stat
            .lines()
            .find_map(|line| line.strip_prefix("cpu "))
            .ok_or(invalid)?;
        // Exclude guest fields, which are already included in user/nice time.
        let ticks = cpu
            .split_whitespace()
            .take(8)
            .map(str::parse::<u64>)
            .collect::<Result<Vec<_>, _>>()
            .map_err(|_| invalid)?;
        let total_cpu = ticks
            .iter()
            .try_fold(0u64, |sum, &tick| sum.checked_add(tick))
            .ok_or(invalid)?;
        let idle_cpu = ticks
            .get(3)
            .ok_or(invalid)?
            .checked_add(ticks.get(4).copied().unwrap_or(0))
            .ok_or(invalid)?;
        let cores = stat
            .lines()
            .filter(|line| {
                line.strip_prefix("cpu")
                    .and_then(|s| s.as_bytes().first())
                    .is_some_and(u8::is_ascii_digit)
            })
            .count();
        let memory_kib = |key: &str| -> Result<u64, CollectError> {
            let rest = memory
                .lines()
                .find_map(|line| line.strip_prefix(key))
                .ok_or(invalid)?;
            let mut fields = rest.split_whitespace();
            let kib = fields
                .next()
                .ok_or(invalid)?
                .parse::<u64>()
                .map_err(|_| invalid)?;
            if fields.next() != Some("kB") {
                return Err(invalid);
            }
            kib.checked_mul(1024).ok_or(invalid)
        };
        let total_memory = memory_kib("MemTotal:")?;
        let available_memory = memory_kib("MemAvailable:")?;
        if total_memory == 0 || available_memory > total_memory {
            return Err(invalid);
        }
        let mut interfaces = BTreeMap::new();
        for (name, fields) in network.lines().filter_map(|line| line.split_once(':')) {
            let name = name.trim();
            if name == "lo" || name.is_empty() {
                continue;
            }
            let mut fields = fields.split_whitespace();
            let rx = fields.next().ok_or(invalid)?.parse().map_err(|_| invalid)?;
            let tx = fields.nth(7).ok_or(invalid)?.parse().map_err(|_| invalid)?;
            interfaces.insert(name.to_string(), (rx, tx));
        }
        Ok(Counters {
            total_cpu,
            idle_cpu,
            cpu_percent: None,
            cores,
            total_memory,
            available_memory,
            interfaces,
        })
    }
}

fn percent(value: &str) -> Option<f64> {
    let value: f64 = value.trim().parse().ok()?;
    (0.0..=100.0).contains(&value).then_some(value)
}

fn darwin_bytes(value: &str) -> Option<u64> {
    let number_end = value.find(|ch: char| !ch.is_ascii_digit() && ch != '.')?;
    let (number, unit) = value.split_at(number_end);
    let magnitude: f64 = number.parse().ok()?;
    let multiplier = match unit {
        "B" => 1.0,
        "K" => 1024.0,
        "M" => 1024.0 * 1024.0,
        "G" => 1024.0 * 1024.0 * 1024.0,
        "T" => 1024.0 * 1024.0 * 1024.0 * 1024.0,
        _ => return None,
    };
    let bytes = magnitude * multiplier;
    (0.0..u64::MAX as f64)
        .contains(&bytes)
        .then_some(bytes as u64)
}

fn darwin_interfaces(network: &str) -> BTreeMap<String, (u64, u64)> {
    let mut interfaces = BTreeMap::new();
    let mut lines = network.lines();
    let Some(header) = lines.next() else {
        return interfaces;
    };
    let Some(rx) = header
        .split_whitespace()
        .position(|column| column == "Ibytes")
    else {
        return interfaces;
    };
    let Some(tx) = header
        .split_whitespace()
        .position(|column| column == "Obytes")
    else {
        return interfaces;
    };
    for line in lines {
        let fields: Vec<_> = line.split_whitespace().collect();
        let name = fields
            .first()
            .copied()
            .unwrap_or_default()
            .trim_end_matches('*');
        if name.is_empty()
            || name == "lo0"
            || !fields
                .get(2)
                .is_some_and(|network| network.starts_with("<Link#"))
        {
            continue;
        }
        if let (Some(rx), Some(tx)) = (
            fields.get(rx).and_then(|value| value.parse().ok()),
            fields.get(tx).and_then(|value| value.parse().ok()),
        ) {
            interfaces.insert(name.into(), (rx, tx));
        }
    }
    interfaces
}

fn darwin_counters(data: &str) -> Option<Counters> {
    let (sysctl, rest) = data
        .strip_prefix("shellumi-darwin-v1\n")?
        .split_once("\n--top--\n")?;
    let (top, network) = rest.split_once("\n--network--\n")?;
    let mut sysctl = sysctl.lines();
    let total_memory = sysctl.next()?.trim().parse::<u64>().ok()?;
    let cores = sysctl.next()?.trim().parse::<usize>().ok()?;
    if total_memory == 0 || cores == 0 {
        return None;
    }
    let idle = top
        .lines()
        .rev()
        .find_map(|line| line.strip_prefix("CPU usage:"))?
        .split(',')
        .find_map(|part| part.trim().strip_suffix("% idle").and_then(percent))?;
    let used = top
        .lines()
        .rev()
        .find_map(|line| line.strip_prefix("PhysMem:"))?
        .split_whitespace()
        .next()
        .and_then(darwin_bytes)?;
    // top rounds quantities displayed in G; don't report more than installed.
    if used > total_memory.saturating_add(total_memory / 10) {
        return None;
    }
    Some(Counters {
        total_cpu: 0,
        idle_cpu: 0,
        cpu_percent: Some(100.0 - idle),
        cores,
        total_memory,
        available_memory: total_memory.saturating_sub(used),
        interfaces: darwin_interfaces(network),
    })
}

fn probe_arguments(plan: &ConnectionPlan) -> Result<Vec<String>, CollectError> {
    if plan.uses_askpass()
        || plan.jump_host.is_some()
        || plan.ssh_arguments.iter().any(|arg| {
            [
                "HostKeyAlgorithms=",
                "PubkeyAcceptedAlgorithms=",
                "PubkeyAcceptedKeyTypes=",
                "KexAlgorithms=",
                "Ciphers=",
                "MACs=",
            ]
            .iter()
            .any(|prefix| arg.starts_with(prefix))
        })
    {
        return Err(CollectError::Unsupported);
    }
    if plan
        .authentication_options
        .iter()
        .any(|(key, value)| key == "PreferredAuthentications" && value != "publickey")
    {
        return Err(CollectError::Unsupported);
    }
    let mut args: Vec<String> = [
        "-F",
        "none",
        "-T",
        "-o",
        "BatchMode=yes",
        "-o",
        "PreferredAuthentications=publickey",
        "-o",
        "PasswordAuthentication=no",
        "-o",
        "KbdInteractiveAuthentication=no",
        "-o",
        "ConnectTimeout=4",
        "-o",
        "ConnectionAttempts=1",
        "-o",
        "ClearAllForwardings=yes",
        "-o",
        "UpdateHostKeys=no",
        "-o",
        "PermitLocalCommand=no",
    ]
    .into_iter()
    .map(str::to_owned)
    .collect();
    args.extend(plan.ssh_arguments.iter().map(|arg| {
        if arg == "StrictHostKeyChecking=ask" {
            "StrictHostKeyChecking=yes".to_owned()
        } else {
            arg.clone()
        }
    }));
    Ok(args)
}

/// A separate unattended session cannot discover a route, change host trust,
/// reuse user SSH config, or attach to any control master.
fn background_probe(plan: &ConnectionPlan) -> Result<BackgroundProbe, CollectError> {
    if plan.jump_host.is_some() {
        return Err(CollectError::BackgroundRouteUnsupported);
    }
    let credentials = plan.uses_askpass();
    let environment = if plan.uses_vault_password() {
        Vec::new()
    } else {
        crate::askpass::environment(plan).map_err(|_| CollectError::BackgroundAuthentication)?
    };
    let mut args: Vec<String> = [
        "-F",
        "none",
        "-T",
        "-o",
        "StrictHostKeyChecking=yes",
        "-o",
        "NoHostAuthenticationForLocalhost=no",
        "-o",
        "ControlMaster=no",
        "-o",
        "ControlPath=none",
        "-o",
        "ControlPersist=no",
        "-o",
        "ProxyCommand=none",
        "-o",
        "ClearAllForwardings=yes",
        "-o",
        "ForwardAgent=no",
        "-o",
        "ForwardX11=no",
        "-o",
        "UpdateHostKeys=no",
        "-o",
        "PermitLocalCommand=no",
        "-o",
        "KbdInteractiveAuthentication=no",
        "-o",
        "ConnectTimeout=4",
        "-o",
        "ConnectionAttempts=1",
        "-o",
        "ServerAliveInterval=15",
        "-o",
        "ServerAliveCountMax=2",
        "-o",
        "NumberOfPasswordPrompts=1",
        "-o",
        if credentials {
            "BatchMode=no"
        } else {
            "BatchMode=yes"
        },
        "-o",
        if plan.password_ref.is_some() || plan.uses_vault_password() {
            "PasswordAuthentication=yes"
        } else {
            "PasswordAuthentication=no"
        },
    ]
    .into_iter()
    .map(str::to_owned)
    .collect();
    // Preserve the saved identity and any foreground-approved compatibility.
    args.extend(plan.ssh_arguments.iter().cloned());
    Ok(BackgroundProbe {
        args: args.into(),
        environment: environment.into(),
        vault_plan: plan.uses_vault_password().then(|| Box::new(plan.clone())),
    })
}

fn multiplex_socket_ready(args: &[String]) -> bool {
    let socket = args
        .windows(2)
        .find(|pair| pair[0] == "-S")
        .map(|pair| &pair[1]);
    let Some(socket) = socket else { return true };
    #[cfg(unix)]
    {
        use std::os::unix::fs::FileTypeExt;
        std::fs::symlink_metadata(socket).is_ok_and(|meta| meta.file_type().is_socket())
    }
    #[cfg(not(unix))]
    {
        let _ = socket;
        false
    }
}

fn probe_output(
    args: &[String],
    command: &'static str,
    limit: usize,
    cancel: &AtomicBool,
) -> Result<Vec<u8>, CollectError> {
    probe_output_with_deadline(args, command, limit, PROBE_TIMEOUT, cancel)
}

fn probe_output_with_deadline(
    args: &[String],
    command: &'static str,
    limit: usize,
    timeout: Duration,
    cancel: &AtomicBool,
) -> Result<Vec<u8>, CollectError> {
    if cancel.load(Ordering::Relaxed) {
        return Err(CollectError::Cancelled);
    }
    if !multiplex_socket_ready(args) {
        return Err(CollectError::AwaitingSsh);
    }
    let mut child = shellumi_core::process::background_command("ssh")
        .args(args)
        .arg(command)
        .stdin(Stdio::null())
        .env("SSH_ASKPASS_REQUIRE", "never")
        .env_remove("SSH_ASKPASS")
        .env("LC_ALL", "C")
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(|_| CollectError::Connection)?;
    let (Some(stdout), Some(stderr)) = (child.stdout.take(), child.stderr.take()) else {
        let _ = child.kill();
        let _ = child.wait();
        return Err(CollectError::Connection);
    };
    let output = std::thread::spawn(move || {
        let mut output = Vec::new();
        stdout.take((limit + 1) as u64).read_to_end(&mut output)?;
        Ok::<_, std::io::Error>(output)
    });
    let diagnostic = std::thread::spawn(move || {
        let mut diagnostic = Vec::new();
        stderr.take(4096).read_to_end(&mut diagnostic)?;
        Ok::<_, std::io::Error>(diagnostic)
    });
    let started = Instant::now();
    let result = loop {
        if cancel.load(Ordering::Relaxed) {
            break Err(CollectError::Cancelled);
        }
        match child.try_wait() {
            Ok(Some(status)) => break Ok(status),
            Err(_) => break Err(CollectError::Connection),
            Ok(None) if started.elapsed() >= timeout => break Err(CollectError::Timeout),
            Ok(None) => std::thread::sleep(Duration::from_millis(40)),
        }
    };
    if result.is_err() {
        let _ = child.kill();
        let _ = child.wait();
    }
    let output = output.join().map_err(|_| CollectError::Connection)?;
    let diagnostic = diagnostic.join().map_err(|_| CollectError::Connection)?;
    let status = result?;
    if !status.success() {
        // The client exit status 255 can mean trust/auth failure or a denied
        // command channel. Recognize only explicit channel rejection phrases.
        let diagnostic = diagnostic.map_err(|_| CollectError::Connection)?;
        let detail = String::from_utf8_lossy(&diagnostic);
        return Err(probe_failure(status.code(), &detail));
    }
    let output = output.map_err(|_| CollectError::Connection)?;
    if output.len() > limit {
        return Err(CollectError::InvalidMetrics);
    }
    Ok(output)
}

fn probe_failure(exit_code: Option<i32>, detail: &str) -> CollectError {
    // On a multiplexed connection the human-readable resource-shortage
    // reason can stay on the foreground master. The passenger receives
    // "Session open refused by peer", which is equally non-retryable here.
    if detail.lines().any(|line| {
        let line = line.trim_start();
        let channel_open = line
            .strip_prefix("channel ")
            .and_then(|rest| rest.split_once(": open failed: "))
            .is_some_and(|(number, reason)| {
                !number.is_empty()
                    && number.bytes().all(|byte| byte.is_ascii_digit())
                    && (reason.starts_with("resource shortage")
                        || reason.starts_with("administratively prohibited"))
            });
        channel_open
            || line.starts_with(
                "mux_client_request_session: session request failed: Session open refused",
            )
    }) {
        CollectError::AdjunctRefused
    } else if exit_code.is_some_and(|code| code != 255)
        || detail.lines().any(|line| {
            let line = line.trim_start();
            line.starts_with("exec request failed on channel")
                || line.starts_with("shell request failed on channel")
        })
    {
        CollectError::RemoteCommand
    } else {
        CollectError::Connection
    }
}

#[cfg(test)]
mod adjunct_tests {
    use super::*;

    #[test]
    fn channel_refusal_is_not_an_auth_failure_or_command_failure() {
        assert_eq!(
            probe_failure(Some(255), "channel 3: open failed: resource shortage:"),
            CollectError::AdjunctRefused
        );
        assert_eq!(
            probe_failure(
                Some(255),
                "mux_client_request_session: session request failed: Session open refused by peer"
            ),
            CollectError::AdjunctRefused
        );
        assert_eq!(
            probe_failure(Some(255), "exec request failed on channel 0"),
            CollectError::RemoteCommand
        );
        assert_eq!(
            probe_failure(Some(255), "Host key verification failed."),
            CollectError::Connection
        );
    }

    #[test]
    fn refusal_blocks_both_consumers_until_new_pane_and_never_overlaps() {
        let pane = AdjunctGate::default();
        let cancel = AtomicBool::new(false);
        assert_eq!(
            pane.run(&cancel, || {
                assert_eq!(
                    pane.run(&cancel, || panic!("second probe must not be launched")),
                    Err::<(), _>(CollectError::AdjunctBusy)
                );
                Err::<(), _>(CollectError::AdjunctRefused)
            }),
            Err(CollectError::AdjunctRefused)
        );
        let logo = pane.clone();
        assert_eq!(
            logo.run(&cancel, || panic!("refused pane must not be probed again")),
            Err::<(), _>(CollectError::AdjunctRefused)
        );
        assert_eq!(AdjunctGate::default().run(&cancel, || Ok(42)), Ok(42));
    }
}

fn collect_from(
    execute: impl FnOnce(&'static str) -> Result<Vec<u8>, CollectError>,
) -> Result<(Instant, Counters), CollectError> {
    let collector = PosixMetrics;
    let output = execute(collector.command())?;
    Ok((Instant::now(), collector.parse(&output)?))
}

fn collect(args: &[String], cancel: &AtomicBool) -> Result<(Instant, Counters), CollectError> {
    collect_from(|command| probe_output(args, command, MAX_OUTPUT, cancel))
}

fn collect_cisco_from(
    detected: &mut Option<CiscoOs>,
    mut execute: impl FnMut(&'static [u8]) -> Result<Vec<u8>, CollectError>,
) -> Result<(Instant, Counters), CollectError> {
    let os = match *detected {
        Some(os) => os,
        None => {
            let os = CiscoOs::detect(&execute(cisco::VERSION)?)?;
            *detected = Some(os);
            tracing::debug!(?os, "Detected Cisco monitoring command dialect");
            os
        }
    };
    let report = execute(os.script())?;
    let counters = os.parse(&report).inspect_err(|error| {
        tracing::debug!(?os, reason = ?error, report_bytes = report.len(), "Cisco resource report could not be parsed");
    })?;
    Ok((Instant::now(), counters))
}

fn parse_host_logo(output: &[u8]) -> Option<&'static str> {
    let output = std::str::from_utf8(output).ok()?;
    let mut lines = output.lines();
    if lines.next()? != "shellumi-os-v1" {
        return None;
    }
    match lines.next()? {
        "Darwin" => Some("os_macos"),
        "NX-OS" => Some("os_cisco_nxos"),
        "Cisco IOS" | "Cisco IOS XE" => Some("os_cisco_ios"),
        "FreeBSD" => Some("os_freebsd"),
        "OpenBSD" => Some("os_openbsd"),
        "NetBSD" => Some("os_netbsd"),
        "Linux" => {
            let logo = lines
                .find_map(|line| line.strip_prefix("ID="))
                .map(|id| id.trim().trim_matches(['"', '\'']))
                .map(|id| match id {
                    "debian" => "os_debian",
                    "ubuntu" => "os_ubuntu",
                    "fedora" => "os_fedora",
                    "rhel" => "os_rhel",
                    "alpine" => "os_alpine",
                    "arch" => "os_arch",
                    "kali" => "os_kali",
                    "opensuse" | "opensuse-leap" | "opensuse-tumbleweed" => "os_opensuse",
                    "rocky" => "os_rocky",
                    "almalinux" => "os_almalinux",
                    "centos" => "os_centos",
                    "android" => "os_android",
                    _ => "os_linux",
                })
                .unwrap_or("os_linux");
            Some(logo)
        }
        _ => None,
    }
}

fn request_current<T: PartialEq>(
    expected: &T,
    current: Option<&T>,
    owner: &Arc<AtomicBool>,
    active: Option<&Arc<AtomicBool>>,
) -> bool {
    !owner.load(Ordering::Relaxed)
        && current == Some(expected)
        && active.is_some_and(|active| Arc::ptr_eq(active, owner))
}

impl Shellumi {
    fn terminal_resources_scope(&self, pane_id: u64) -> Option<Scope> {
        if !self.terminal_resources_enabled() {
            return None;
        }
        let mut scope = self.ssh_adjunct_scope(pane_id)?;
        let HostState::Loaded(hosts) = &self.hosts else {
            return None;
        };
        let host = hosts.iter().find(|host| host.id == scope.host)?;
        let plan = self.terminal_resources.plans.get(&pane_id)?;
        scope.cisco = self.monitor_host_is_cisco(host);
        if scope.cisco {
            scope.interval = scope.interval.max(CISCO_MIN_INTERVAL);
        }
        let separate_still_authorized = plan
            .separate_opt_in
            .as_ref()
            .is_none_or(|opt_in| opt_in.vault_generation == scope.vault_generation);
        if plan.background.is_some() && separate_still_authorized {
            scope.background = plan.background.clone();
        } else if scope.cisco {
            scope.args = Err(CollectError::CiscoNeedsSeparateSession);
        } else if plan.socket.is_none() {
            // Off means no extra login, even when OpenSSH cannot multiplex.
            scope.args = Err(CollectError::SharedChannelUnavailable);
        }
        Some(scope)
    }

    fn monitor_host_is_cisco(&self, host: &SavedHost) -> bool {
        let config = host.protocol_config.as_deref();
        [
            crate::host_logo::manual_logo(config),
            crate::host_logo::discovered_logo(config),
            self.detected_host_logo(host),
        ]
        .into_iter()
        .any(shellumi_core::host_logo::is_cisco)
    }

    fn ssh_adjunct_scope(&self, pane_id: u64) -> Option<Scope> {
        if self.page.is_some()
            || self.unlock_vault_modal.is_some()
            || self.setup_wizard_modal.is_some()
            || !self.active_vault_keys.contains_key(&self.active_vault_id)
        {
            return None;
        }
        let tab = self.active_tab_idx.and_then(|index| self.tabs.get(index))?;
        let pane = tab.panes.iter().find(|pane| pane.id == pane_id)?;
        if pane.kind != SessionKind::Ssh
            || pane.session.is_none()
            || pane.vault_id != self.active_vault_id
        {
            return None;
        }
        let host = pane.host_id?;
        let HostState::Loaded(hosts) = &self.hosts else {
            return None;
        };
        let saved = hosts.iter().find(|saved| {
            saved.id == host && saved.protocol() == shellumi_core::ConnectionProtocol::Ssh
        })?;
        let plan = self.terminal_resources.plans.get(&pane.id)?;
        let host_revision = self
            .connection_ops
            .host_revisions
            .get(&host)
            .copied()
            .unwrap_or(0);
        if plan.vault != self.active_vault_id
            || plan.saved_destination != saved.destination
            || plan.host_revision != host_revision
        {
            return None;
        }
        Some(Scope {
            adjunct: plan.adjunct.clone(),
            vault: self.active_vault_id.clone(),
            vault_generation: self.vault_load_generation,
            host,
            host_revision,
            interval: self
                .terminal_resources_interval()
                .clamp(Duration::from_secs(5), Duration::from_secs(300)),
            cisco: false,
            args: plan.args.clone(),
            background: None,
        })
    }

    /// Pin the collector to the validated SSH plan used to start this pane.
    /// Never resolve a later host edit into an already-open SSH session.
    pub(crate) fn register_terminal_resource_plan(
        &mut self,
        pane_id: u64,
        plan: &ConnectionPlan,
        host: &SavedHost,
        socket: Option<MonitorSocket>,
    ) {
        let args = match &socket {
            Some(socket) => Ok(socket.probe_args(&plan.destination)),
            None if plan.uses_vault_password() => Err(CollectError::BackgroundAuthentication),
            None => probe_arguments(plan).map(Arc::from),
        };
        let separate_configured = shellumi_core::host_logo::separate_ssh_monitor(
            host.protocol_config.as_deref(),
            self.monitor_host_is_cisco(host)
                .then_some("os_cisco_switch"),
        );
        let separate_opt_in = SeparateMonitorOptIn::new(
            plan,
            self.terminal_resources_enabled(),
            socket.is_some(),
            separate_configured,
            self.vault_load_generation,
        );
        let background = separate_configured.then(|| background_probe(plan));
        self.terminal_resources.plans.insert(
            pane_id,
            TerminalPlan {
                adjunct: AdjunctGate::default(),
                args,
                background,
                separate_opt_in,
                saved_destination: host.destination.clone(),
                host_revision: self
                    .connection_ops
                    .host_revisions
                    .get(&host.id)
                    .copied()
                    .unwrap_or(0),
                socket,
                vault: self.active_vault_id.clone(),
            },
        );
    }

    pub(crate) fn revoke_terminal_monitor_vault(&mut self, vault: &str) {
        self.terminal_resources
            .plans
            .retain(|_, plan| plan.vault != vault);
        self.prune_host_history();
        self.terminal_resources
            .panes
            .retain(|_, monitor| monitor.scope.vault != vault);
        if self.terminal_resources.logos.vault.as_deref() == Some(vault) {
            self.terminal_resources.logos = LogoDetection::default();
        }
    }

    fn host_logo_scope(&self) -> Option<LogoKey> {
        if !self.host_logo_detection_enabled()
            || self.page.is_some()
            || self.unlock_vault_modal.is_some()
            || self.setup_wizard_modal.is_some()
            || !self.active_vault_keys.contains_key(&self.active_vault_id)
        {
            return None;
        }
        let tab = self.active_tab_idx.and_then(|idx| self.tabs.get(idx))?;
        let pane = tab.panes.get(tab.active_pane_idx)?;
        if pane.kind != SessionKind::Ssh
            || pane.vault_id != self.active_vault_id
            || pane.session.is_none()
        {
            return None;
        }
        let HostState::Loaded(hosts) = &self.hosts else {
            return None;
        };
        let host = hosts.iter().find(|host| Some(host.id) == pane.host_id)?;
        if host.protocol() != shellumi_core::ConnectionProtocol::Ssh
            || crate::host_logo::manual_logo(host.protocol_config.as_deref()).is_some()
            || shellumi_core::host_logo::is_cisco(crate::host_logo::discovered_logo(
                host.protocol_config.as_deref(),
            ))
        {
            return None;
        }
        let plan = self.terminal_resources.plans.get(&pane.id)?;
        if plan.socket.is_some() && !multiplex_socket_ready(plan.args.as_ref().ok()?) {
            return None;
        }
        let revision = self
            .connection_ops
            .host_revisions
            .get(&host.id)
            .copied()
            .unwrap_or(0);
        if plan.saved_destination != host.destination || plan.host_revision != revision {
            return None;
        }
        Some(LogoKey {
            adjunct: plan.adjunct.clone(),
            vault: self.active_vault_id.clone(),
            host: host.id,
            saved_destination: host.destination.clone(),
            host_revision: revision,
            args: plan.args.as_ref().ok()?.clone(),
        })
    }

    pub(crate) fn detected_host_logo(&self, host: &SavedHost) -> Option<&'static str> {
        if !self.host_logo_detection_enabled()
            || !self.active_vault_keys.contains_key(&self.active_vault_id)
            || host.protocol() != shellumi_core::ConnectionProtocol::Ssh
            || crate::host_logo::manual_logo(host.protocol_config.as_deref()).is_some()
        {
            return None;
        }
        let revision = self
            .connection_ops
            .host_revisions
            .get(&host.id)
            .copied()
            .unwrap_or(0);
        self.terminal_resources
            .logos
            .cached
            .iter()
            .rev()
            .find(|(key, _)| {
                key.vault == self.active_vault_id
                    && key.host == host.id
                    && key.saved_destination == host.destination
                    && key.host_revision == revision
            })
            .and_then(|(_, logo)| *logo)
    }

    fn sync_host_logo_detection(&mut self, cx: &mut Context<Self>) {
        let enabled_vault = (self.host_logo_detection_enabled()
            && self.active_vault_keys.contains_key(&self.active_vault_id))
        .then(|| self.active_vault_id.clone());
        let key = self.host_logo_scope();
        let generation = self.vault_load_generation;
        let state = &mut self.terminal_resources.logos;
        if state.vault != enabled_vault {
            *state = LogoDetection::default();
            state.vault = enabled_vault;
        }
        if let Some((active, at_generation, _)) = &state.in_flight {
            if *at_generation == generation && Some(active) == key.as_ref() {
                return;
            }
            state.cancel_in_flight();
        }
        let Some(key) = key else { return };
        if key.adjunct.refusal_latched() || state.cached.iter().any(|(cached, _)| *cached == key) {
            return;
        }
        let cancel = Arc::new(AtomicBool::new(false));
        state.in_flight = Some((key.clone(), generation, cancel.clone()));
        cx.spawn(async move |weak, cx| {
            let args = key.args.clone();
            let adjunct = key.adjunct.clone();
            let task_cancel = cancel.clone();
            let result = cx
                .background_executor()
                .spawn(async move {
                    adjunct.run(&task_cancel, || {
                        probe_output(&args, OS_PROBE, MAX_LOGO_OUTPUT, &task_cancel)
                            .map(|data| parse_host_logo(&data))
                    })
                })
                .await;
            let _ = weak.update(cx, |app, cx| {
                if app.vault_load_generation != generation
                    || !request_current(
                        &key,
                        app.host_logo_scope().as_ref(),
                        &cancel,
                        app.terminal_resources
                            .logos
                            .in_flight
                            .as_ref()
                            .map(|(_, _, active)| active),
                    )
                {
                    return;
                }
                let state = &mut app.terminal_resources.logos;
                state.in_flight = None;
                let logo = match result {
                    Ok(logo) => logo,
                    Err(CollectError::Cancelled | CollectError::AdjunctBusy) => return,
                    Err(CollectError::AdjunctRefused) => {
                        tracing::debug!("SSH host declined the auxiliary probe channel");
                        cx.notify();
                        return;
                    }
                    Err(reason) => {
                        tracing::debug!(?reason, "SSH host logo detection unavailable");
                        None
                    }
                };
                if state.cached.len() == MAX_LOGO_CACHE {
                    state.cached.pop_front();
                }
                state.cached.push_back((key, logo));
                cx.notify();
            });
        })
        .detach();
    }

    pub(crate) fn sync_terminal_resources(&mut self, cx: &mut Context<Self>) {
        let current_panes: HashSet<u64> = self
            .tabs
            .iter()
            .flat_map(|tab| tab.panes.iter().map(|pane| pane.id))
            .collect();
        self.terminal_resources
            .plans
            .retain(|pane, _| current_panes.contains(pane));
        self.prune_host_history();
        self.sync_host_logo_detection(cx);
        let desired: BTreeMap<_, _> = self
            .active_tab_idx
            .and_then(|index| self.tabs.get(index))
            .into_iter()
            .flat_map(|tab| &tab.panes)
            .filter_map(|pane| Some((pane.id, self.terminal_resources_scope(pane.id)?)))
            .collect();
        self.terminal_resources.retain_visible_scopes(&desired);
        for (pane_id, scope) in desired {
            if !self.terminal_resources.panes.contains_key(&pane_id) {
                self.start_pane_monitor(pane_id, scope, cx);
            }
        }
    }

    pub(crate) fn monitored_snippet_platform(
        &self,
        pane_id: u64,
    ) -> Option<shellumi_core::snippet::SnippetPlatform> {
        use shellumi_core::snippet::SnippetPlatform;
        let monitor = self.terminal_resources.panes.get(&pane_id)?;
        if self.terminal_resources_scope(pane_id).as_ref() != Some(&monitor.scope) {
            return None;
        }
        Some(match monitor.cisco_os? {
            CiscoOs::Ios => SnippetPlatform::CiscoIos,
            CiscoOs::IosXe => SnippetPlatform::CiscoIosXe,
            CiscoOs::NxOs => SnippetPlatform::CiscoNxOs,
        })
    }

    fn start_pane_monitor(&mut self, pane_id: u64, scope: Scope, cx: &mut Context<Self>) {
        let mut monitor = PaneMonitor::new(scope.clone());
        let setup_error = match &scope.background {
            Some(Ok(_)) => None,
            Some(Err(reason)) => Some(*reason),
            None => scope.args.as_ref().err().copied().or_else(|| {
                scope
                    .adjunct
                    .refusal_latched()
                    .then_some(CollectError::AdjunctRefused)
            }),
        };
        if let Some(reason) = setup_error {
            monitor.status = Some(reason.message());
            self.terminal_resources.panes.insert(pane_id, monitor);
            return;
        }
        let cancel = Arc::new(AtomicBool::new(false));
        monitor.cancel = Some(cancel.clone());
        self.terminal_resources.panes.insert(pane_id, monitor);
        cx.spawn(async move |weak, cx| {
            let started = Instant::now();
            let background_monitor = scope.background.as_ref().map(|plan| {
                BackgroundMonitor::start(
                    plan.as_ref().map_err(|reason| *reason)?.clone(),
                    scope.cisco,
                    cancel.clone(),
                )
            });
            loop {
                if cancel.load(Ordering::Relaxed) {
                    return;
                }
                let args = scope.args.clone();
                let background = background_monitor.clone();
                let adjunct = scope.adjunct.clone();
                let request_cancel = cancel.clone();
                let (cisco_os, result) = cx
                    .background_executor()
                    .spawn(async move {
                        if let Some(background) = background {
                            let background = match background {
                                Ok(background) => background,
                                Err(error) => return (None, Err(error)),
                            };
                            // If the foreground has a private control socket, wait until
                            // the interactive SSH connection has authenticated first.
                            if args
                                .as_ref()
                                .is_ok_and(|args| !multiplex_socket_ready(args))
                            {
                                return (None, Err(CollectError::AwaitingSsh));
                            }
                            background.sample(&request_cancel)
                        } else {
                            let result = args.and_then(|args| {
                                adjunct.run(&request_cancel, || collect(&args, &request_cancel))
                            });
                            (None, result)
                        }
                    })
                    .await;
                let delay = weak.update(cx, |app, cx| {
                    let current = app.terminal_resources_scope(pane_id);
                    let monitor = app.terminal_resources.panes.get_mut(&pane_id)?;
                    if !request_current(&scope, current.as_ref(), &cancel, monitor.cancel.as_ref())
                    {
                        return None;
                    }
                    if let Some(os) = cisco_os {
                        monitor.cisco_os = Some(os);
                    }
                    match result {
                        Ok((now, counters)) => {
                            let reading =
                                Reading::between(monitor.previous.as_ref(), now, &counters);
                            if monitor.last_sample.is_none() {
                                tracing::debug!(
                                    pane_id,
                                    cisco = scope.cisco,
                                    elapsed_ms = started.elapsed().as_millis() as u64,
                                    cpu = reading.cpu.is_some(),
                                    memory = reading.memory_total > 0,
                                    interface_counters = !counters.interfaces.is_empty(),
                                    "Received first terminal resource sample"
                                );
                            }
                            monitor.previous = Some((now, counters));
                            monitor.last_sample = Some(now);
                            monitor.status = None;
                            monitor.failures = 0;
                            if monitor.history.len() == MAX_HISTORY {
                                monitor.history.pop_front();
                            }
                            monitor.history.push_back(reading);
                        }
                        Err(CollectError::Cancelled) => return None,
                        Err(CollectError::AdjunctBusy) => return Some(Duration::from_millis(200)),
                        Err(CollectError::AwaitingSsh) => {
                            let waiting = CollectError::AwaitingSsh;
                            if monitor.status != Some(waiting.message()) {
                                monitor.status = Some(waiting.message());
                                cx.notify();
                            }
                            monitor.previous = None;
                            monitor.failures = 0;
                            // The authentication readiness check is not a metrics
                            // poll. Do not defer the first sample for 30–300 seconds.
                            return Some(monitor_next_poll(scope.interval, Some(waiting), 0));
                        }

                        Err(err) => {
                            tracing::debug!(reason = ?err, "Terminal resource probe unavailable");
                            monitor.status = Some(err.message());
                            monitor.previous = None;
                            monitor.failures = monitor.failures.saturating_add(1);
                            if matches!(
                                err,
                                CollectError::Unsupported
                                    | CollectError::RemoteCommand
                                    | CollectError::AdjunctRefused
                                    | CollectError::UnsupportedPlatform
                                    | CollectError::CiscoVersionUnknown
                                    | CollectError::CiscoCommandsUnavailable
                                    | CollectError::BackgroundAuthentication
                                    | CollectError::BackgroundRouteUnsupported
                                    | CollectError::BackgroundOutputLimit
                            ) {
                                cx.notify();
                                return None;
                            }
                        }
                    }
                    cx.notify();
                    Some(monitor_next_poll(scope.interval, None, monitor.failures))
                });
                let Ok(Some(delay)) = delay else { return };
                cx.background_executor().timer(delay).await;
            }
        })
        .detach();
    }

    fn can_offer_separate_monitor(&self, pane_id: u64) -> bool {
        let Some(scope) = self.terminal_resources_scope(pane_id) else {
            return false;
        };
        scope.args == Err(CollectError::SharedChannelUnavailable)
            && self
                .terminal_resources
                .plans
                .get(&pane_id)
                .and_then(|plan| plan.separate_opt_in.as_ref())
                .is_some_and(|opt_in| opt_in.can_accept(scope.vault_generation))
    }

    fn start_separate_monitor_for_pane(&mut self, pane_id: u64, cx: &mut Context<Self>) {
        if !self.can_offer_separate_monitor(pane_id) {
            tracing::debug!(pane_id, "Ignored stale separate SSH monitor action");
            return;
        }
        let Some(plan) = self.terminal_resources.plans.get_mut(&pane_id) else {
            return;
        };
        let Some(probe) = plan
            .separate_opt_in
            .as_mut()
            .and_then(|opt_in| opt_in.accept(self.vault_load_generation))
        else {
            return;
        };
        plan.background = Some(probe);
        tracing::debug!(pane_id, "Authorized one separate SSH monitor for pane");
        self.sync_terminal_resources(cx);
        cx.notify();
    }

    pub(crate) fn render_terminal_resources(
        &self,
        pane_id: u64,
        cx: &mut Context<Self>,
    ) -> Option<Div> {
        use gpui::prelude::*;
        let monitor = self.terminal_resources.panes.get(&pane_id)?;
        if monitor.status == Some(CollectError::SharedChannelUnavailable.message())
            && self.can_offer_separate_monitor(pane_id)
        {
            return Some(
                div()
                    .flex()
                    .items_center()
                    .gap_2()
                    .min_w_0()
                    .h(px(RESOURCE_LANE_HEIGHT))
                    .px_2()
                    .child(
                        AppButton::with_icon_sized(
                            ("start-separate-ssh-monitor", pane_id),
                            "Start separate SSH monitor",
                            ButtonVariant::Secondary,
                            ButtonSize::Sm,
                            ActionIcon::Play,
                        )
                        .h(px(22.0))
                        .flex_shrink_0()
                        .on_click(cx.listener(move |app, _, _, cx| {
                            app.start_separate_monitor_for_pane(pane_id, cx);
                        })),
                    )
                    .child(
                        div()
                            .min_w_0()
                            .truncate()
                            .text_xs()
                            .text_color(theme::text_secondary())
                            .child("This SSH client cannot share the terminal connection."),
                    ),
            );
        }
        let status = monitor.status.map(|error| match monitor.last_sample {
            Some(at) => format!("Stale · {}s ago · {error}", at.elapsed().as_secs()),
            None => error.to_owned(),
        });
        let graphs = match monitor.history.back() {
            Some(reading) => resources_bar(&monitor.history, reading, status, monitor.scope.cisco),
            None => empty_bar(status.unwrap_or_else(|| "Waiting for host resources…".into())),
        };
        let opacity = f32::from(
            self.desktop
                .preferences
                .terminal_resources_opacity_percent
                .min(100),
        ) / 100.0;
        Some(
            div().child(
                div()
                    .id(("pane-resource-graphs", pane_id))
                    .opacity(opacity)
                    .hover(|style| style.opacity(1.0))
                    .child(graphs),
            ),
        )
    }
}

pub(crate) const RESOURCE_LANE_HEIGHT: f32 = 24.0;

fn graph_grid() -> Div {
    div()
        .relative()
        .w_full()
        .min_w_0()
        .h(px(RESOURCE_LANE_HEIGHT))
        .flex_none()
        .overflow_hidden()
        .rounded_md()
        .px_1()
        .text_xs()
        .text_color(theme::text_secondary())
        .grid()
        .grid_cols(3)
        .gap_1()
}

fn empty_bar(status: String) -> Div {
    // Keep the same metric slots in the layout while waiting for the first sample.
    let mut grid = graph_grid();
    for id in ["resources-cpu", "resources-memory", "resources-network"] {
        grid = grid.child(metric(
            id,
            String::new(),
            status.clone(),
            std::iter::empty(),
            100.0,
            false,
        ));
    }
    grid.child(
        div()
            .absolute()
            .inset_0()
            .flex()
            .items_center()
            .px_2()
            .overflow_hidden()
            .whitespace_nowrap()
            .child(status),
    )
}

#[cfg(feature = "monitoring-acceptance")]
pub(crate) mod graph_acceptance;

const GRAPH_HEIGHT: f32 = 14.0;

fn sparkline_samples(
    values: impl ExactSizeIterator<Item = Option<f64>>,
    maximum: f64,
) -> [Option<f32>; MAX_HISTORY] {
    let mut samples = [None; MAX_HISTORY];
    let skip = values.len().saturating_sub(MAX_HISTORY);
    let padding = MAX_HISTORY.saturating_sub(values.len());
    for (slot, value) in samples[padding..].iter_mut().zip(values.skip(skip)) {
        *slot = value
            .filter(|value| value.is_finite() && *value >= 0.0)
            .map(|value| (value / maximum.max(1.0)).clamp(0.0, 1.0) as f32);
    }
    samples
}

/// Adjacent valid observations form a continuous stroke. Gaps split that stroke;
/// a single observation is a point, not a column or an invented trend.
fn sparkline_runs(
    samples: &[Option<f32>; MAX_HISTORY],
) -> impl Iterator<Item = (usize, &[Option<f32>])> {
    let mut offset = 0;
    samples.split(Option::is_none).filter_map(move |run| {
        let start = offset;
        offset += run.len() + 1;
        (!run.is_empty()).then_some((start, run))
    })
}

fn sparkline(
    values: impl ExactSizeIterator<Item = Option<f64>>,
    maximum: f64,
    stale: bool,
) -> impl gpui::IntoElement {
    use gpui::prelude::*;
    use gpui::{canvas, point, quad, size, transparent_black, BorderStyle, Bounds, PathBuilder};

    let samples = sparkline_samples(values, maximum);
    let color = if stale {
        theme::warning()
    } else {
        theme::accent_blue()
    };
    canvas(
        |bounds, _, _| {
            #[cfg(feature = "monitoring-acceptance")]
            graph_acceptance::record_slot(bounds);
            let _ = bounds;
        },
        move |bounds, (), window, _| {
            let inset = px(1.5);
            if bounds.size.width <= inset * 2.0 || bounds.size.height <= inset * 2.0 {
                return;
            }
            if !bounds.intersects(&window.content_mask().bounds) {
                return;
            }
            let plot = bounds.inset(inset);
            let position = |index: usize, normalized: f32| {
                point(
                    plot.left() + plot.size.width * (index as f32 / (MAX_HISTORY - 1) as f32),
                    plot.bottom() - plot.size.height * normalized,
                )
            };
            for (start, run) in sparkline_runs(&samples) {
                let mut points = run.iter().enumerate().filter_map(|(offset, sample)| {
                    sample.map(|sample| position(start + offset, sample))
                });
                let Some(first) = points.next() else { continue };
                if run.len() == 1 {
                    let dot =
                        Bounds::new(first - point(inset, inset), size(inset * 2.0, inset * 2.0));
                    window.paint_quad(quad(
                        dot,
                        inset,
                        color,
                        px(0.0),
                        transparent_black(),
                        BorderStyle::Solid,
                    ));
                    continue;
                }
                let mut trend = PathBuilder::stroke(px(1.5));
                trend.move_to(first);
                for current in points {
                    trend.line_to(current);
                }
                match trend.build() {
                    Ok(path) => {
                        window.paint_path(path, color);
                        #[cfg(feature = "monitoring-acceptance")]
                        graph_acceptance::record_stroke(plot);
                    }
                    Err(_) => tracing::debug!("Could not draw resource trend line"),
                }
            }
        },
    )
    .flex_1()
    .min_w_0()
    .h(px(GRAPH_HEIGHT))
}

fn metric(
    id: &'static str,
    label: String,
    details: String,
    values: impl ExactSizeIterator<Item = Option<f64>>,
    maximum: f64,
    stale: bool,
) -> impl gpui::IntoElement {
    use gpui::prelude::*;
    let details: SharedString = details.into();
    div()
        .id(id)
        .min_w_0()
        .w_full()
        .h_full()
        .flex()
        .items_center()
        .overflow_hidden()
        .gap_1()
        .px_1()
        .child(
            div()
                .w(px(58.0))
                .max_w(gpui::relative(0.64))
                .flex_none()
                .overflow_hidden()
                .whitespace_nowrap()
                .child(label),
        )
        .child(sparkline(values, maximum, stale))
        .tooltip(move |_, cx| cx.new(|_| AppTooltip(details.clone())).into())
}

fn memory_percentage(used: u64, total: u64) -> Option<f64> {
    (total > 0).then(|| 100.0 * used.min(total) as f64 / total as f64)
}

fn bytes(value: f64, per_second: bool) -> String {
    let (value, unit) = if value >= 1024.0 * 1024.0 * 1024.0 {
        (value / (1024.0 * 1024.0 * 1024.0), "GiB")
    } else if value >= 1024.0 * 1024.0 {
        (value / (1024.0 * 1024.0), "MiB")
    } else if value >= 1024.0 {
        (value / 1024.0, "KiB")
    } else {
        (value, "B")
    };
    let suffix = if per_second { "/s" } else { "" };
    format!("{value:.1} {unit}{suffix}")
}

fn resources_bar(
    history: &VecDeque<Reading>,
    now: &Reading,
    status: Option<String>,
    cisco: bool,
) -> Div {
    let percentage = |value: Option<f64>| value.map_or("—".to_owned(), |v| format!("{v:.0}%"));
    let cpu = percentage(now.cpu);
    let memory = percentage(memory_percentage(now.memory_used, now.memory_total));
    let ram = bytes(now.memory_used as f64, false);
    let total = bytes(now.memory_total as f64, false);
    let net_details = match now.network {
        Some((rx, tx)) => format!(
            "Interface traffic: ↓ {} ↑ {} · {} · chart shows total RX + TX",
            bytes(rx, true),
            bytes(tx, true),
            if cisco {
                format!("{} physical Ethernet ports", now.interfaces)
            } else if now.interfaces == 0 {
                "Windows active adapters".into()
            } else {
                format!("{} non-loopback interfaces", now.interfaces)
            },
        ),
        None => "No network rate available for this sample.".into(),
    };
    let cpu_details = if now.cores > 0 {
        format!("CPU utilization: {cpu} · {} logical cores", now.cores)
    } else {
        format!("CPU utilization: {cpu}")
    };
    let net_scale = history
        .iter()
        .filter_map(|r| r.network)
        .map(|(rx, tx)| rx + tx)
        .fold(1.0, f64::max);
    let stale = status.is_some();
    let with_status = |details: String| match status.as_ref() {
        Some(status) => format!("{status} · {details}"),
        None => details,
    };
    graph_grid()
        .child(metric(
            "resources-cpu",
            format!("CPU {cpu}"),
            with_status(cpu_details),
            history.iter().map(|r| r.cpu),
            100.0,
            stale,
        ))
        .child(metric(
            "resources-memory",
            format!("RAM {memory}"),
            with_status(if now.memory_total == 0 {
                "No memory counters available for this sample.".into()
            } else {
                format!("Reported memory: {ram} used / {total} total")
            }),
            history
                .iter()
                .map(|r| memory_percentage(r.memory_used, r.memory_total)),
            100.0,
            stale,
        ))
        .child(metric(
            "resources-network",
            if stale {
                "NET stale".into()
            } else if now.network.is_none() {
                "NET —".into()
            } else {
                "NET".into()
            },
            with_status(net_details),
            history.iter().map(|r| r.network.map(|(rx, tx)| rx + tx)),
            net_scale,
            stale,
        ))
}

pub(crate) fn winrm_resources_bar(
    samples: &VecDeque<(
        shellumi_core::winrm::session::WinRmMetrics,
        Option<(f64, f64)>,
    )>,
    status: Option<&str>,
) -> Div {
    let history: VecDeque<_> = samples
        .iter()
        .map(|(metrics, network)| Reading {
            cpu: Some(metrics.cpu_percent),
            cores: 0,
            memory_used: metrics
                .total_memory_bytes
                .saturating_sub(metrics.available_memory_bytes),
            memory_total: metrics.total_memory_bytes,
            network: *network,
            interfaces: 0,
        })
        .collect();
    if let Some(latest) = history.back() {
        resources_bar(&history, latest, status.map(str::to_owned), false)
    } else {
        empty_bar(status.unwrap_or("Waiting for Windows resources…").into())
    }
}

pub(crate) fn terminal_resources_preview() -> Div {
    let cpu = [
        16, 19, 22, 20, 27, 43, 37, 30, 21, 14, 19, 30, 33, 25, 27, 48, 47, 39, 34, 28,
    ];
    let memory = [
        35, 36, 35, 38, 38, 42, 43, 45, 48, 46, 46, 44, 47, 53, 52, 55, 54, 52, 54, 56,
    ];
    let traffic = [
        8, 13, 8, 19, 9, 29, 42, 18, 7, 11, 16, 40, 26, 11, 19, 15, 22, 12, 29, 20,
    ];
    let total_memory = 8 * 1024 * 1024 * 1024;
    let history: VecDeque<_> = cpu
        .into_iter()
        .zip(memory)
        .zip(traffic)
        .map(|((cpu, memory), traffic)| Reading {
            cpu: Some(f64::from(cpu)),
            cores: 8,
            memory_used: total_memory * memory / 100,
            memory_total: total_memory,
            network: Some((f64::from(traffic) * 65_000.0, f64::from(traffic) * 9_800.0)),
            interfaces: 2,
        })
        .collect();
    resources_bar(&history, &history[history.len() - 1], None, false)
}

#[cfg(test)]
mod resource_bar_tests {
    use super::*;

    #[test]
    fn first_sample_rechecks_login_without_changing_the_metrics_interval() {
        for interval in [
            Duration::from_secs(5),
            CISCO_MIN_INTERVAL,
            Duration::from_secs(300),
        ] {
            assert_eq!(
                monitor_next_poll(interval, Some(CollectError::AwaitingSsh), 0),
                Duration::from_millis(500)
            );
            assert_eq!(monitor_next_poll(interval, None, 0), interval);
            assert_eq!(monitor_next_poll(interval, None, 2), interval * 4);
        }
    }

    #[test]
    fn split_monitors_keep_separate_histories_and_cancel_only_removed_panes() {
        let scope = |host| Scope {
            adjunct: AdjunctGate::default(),
            vault: "fixture".into(),
            vault_generation: 1,
            host,
            host_revision: 0,
            interval: Duration::from_secs(5),
            cisco: false,
            args: Err(CollectError::Unsupported),
            background: None,
        };
        let mut resources = TerminalResources::default();
        let mut desired = BTreeMap::new();
        let mut owners = Vec::new();
        for (pane, host, cpu) in [(1, 42, 30.0), (2, 42, 60.0)] {
            let scope = scope(host);
            let mut monitor = PaneMonitor::new(scope.clone());
            let owner = Arc::new(AtomicBool::new(false));
            monitor.cancel = Some(owner.clone());
            monitor.history.push_back(Reading {
                cpu: Some(cpu),
                cores: 1,
                memory_used: 1,
                memory_total: 2,
                network: None,
                interfaces: 0,
            });
            resources.panes.insert(pane, monitor);
            desired.insert(pane, scope);
            owners.push(owner);
        }
        resources.retain_visible_scopes(&desired);
        assert_eq!(resources.panes[&1].history[0].cpu, Some(30.0));
        assert_eq!(resources.panes[&2].history[0].cpu, Some(60.0));
        desired.remove(&1);
        resources.retain_visible_scopes(&desired);
        assert!(owners[0].load(Ordering::Relaxed));
        assert!(!owners[1].load(Ordering::Relaxed));
        assert_eq!(resources.panes[&2].history[0].cpu, Some(60.0));
        desired.get_mut(&2).unwrap().vault_generation += 1;
        resources.retain_visible_scopes(&desired);
        assert!(owners[1].load(Ordering::Relaxed));
        assert!(resources.panes.is_empty());
    }

    #[test]
    fn sparkline_right_aligns_samples_and_never_connects_across_a_gap() {
        let samples = sparkline_samples(
            [Some(0.0), Some(50.0), None, Some(200.0), Some(f64::NAN)].into_iter(),
            100.0,
        );
        assert!(samples[..MAX_HISTORY - 5].iter().all(Option::is_none));
        let runs = sparkline_runs(&samples).collect::<Vec<_>>();
        assert_eq!(
            runs,
            [
                (MAX_HISTORY - 5, &[Some(0.0), Some(0.5)][..]),
                (MAX_HISTORY - 2, &[Some(1.0)][..]),
            ]
        );
        assert_eq!(sparkline_runs(&[None; MAX_HISTORY]).count(), 0);
    }

    #[test]
    fn unavailable_memory_has_no_percentage_and_valid_usage_is_bounded() {
        assert_eq!(memory_percentage(0, 0), None);
        assert_eq!(memory_percentage(5, 20), Some(25.0));
        assert_eq!(memory_percentage(21, 20), Some(100.0));
    }
}

#[cfg(all(test, target_os = "linux"))]
mod acceptance;

#[cfg(all(test, target_os = "macos"))]
mod macos_acceptance;

#[cfg(test)]
mod tests {
    use super::*;

    const FIXTURE: &str = "shellumi-linux-v1\ncpu 100 0 20 800 5 1 2 3 10 5\ncpu0 100 0 20 800\n\n--memory--\nMemTotal: 4096 kB\nMemAvailable: 2048 kB\n\n--network--\n lo: 500 0 0 0 0 0 0 0 800\n eth0: 100 0 0 0 0 0 0 0 200\n";

    #[test]
    fn separate_monitor_offer_is_explicit_direct_and_bound_to_the_pane_vault_generation() {
        let destination = SshDestination::new("test.example", "tester", 2222).unwrap();
        let mut plan = ConnectionPlan::new(destination.clone(), None, None).unwrap();
        let mut opt_in = SeparateMonitorOptIn::new(&plan, true, false, false, 9).unwrap();
        assert!(opt_in.can_accept(9));
        assert!(!opt_in.can_accept(10));
        assert!(opt_in.accept(10).is_none());
        let probe = opt_in.accept(9).unwrap().unwrap();
        assert!(probe
            .args
            .iter()
            .any(|arg| arg == "StrictHostKeyChecking=yes"));
        assert!(opt_in.accept(9).is_none());

        for (enabled, can_share, configured) in [
            (false, false, false),
            (true, true, false),
            (true, false, true),
        ] {
            assert!(SeparateMonitorOptIn::new(&plan, enabled, can_share, configured, 9).is_none());
        }
        plan.authentication_options.push((
            "PreferredAuthentications".into(),
            "keyboard-interactive,password".into(),
        ));
        assert!(SeparateMonitorOptIn::new(&plan, true, false, false, 9).is_none());
        let plan = ConnectionPlan::new(destination.clone(), None, Some("jumphost")).unwrap();
        assert!(SeparateMonitorOptIn::new(&plan, true, false, false, 9).is_none());
        let plan = ConnectionPlan::new_vault_password(
            destination,
            None,
            shellumi_core::SecretString::new("test-fixture-only".to_owned()),
        )
        .unwrap();
        assert!(SeparateMonitorOptIn::new(&plan, true, false, false, 9).is_some());
    }

    #[test]
    fn separate_monitor_never_uses_mux_or_allows_unknown_host_keys() {
        let destination = SshDestination::new("test.example", "tester", 2222).unwrap();
        let plan = ConnectionPlan::new(destination.clone(), None, None).unwrap();
        let probe = background_probe(&plan).unwrap();
        for expected in [
            "StrictHostKeyChecking=yes",
            "NoHostAuthenticationForLocalhost=no",
            "ControlPath=none",
            "ControlMaster=no",
            "ForwardAgent=no",
            "BatchMode=yes",
            "PasswordAuthentication=no",
            "KbdInteractiveAuthentication=no",
        ] {
            assert!(probe.args.iter().any(|arg| arg == expected));
        }
        assert!(!probe.args.iter().any(|arg| arg == "-S"));
        assert!(probe.environment.is_empty());
        assert!(background_probe(
            &ConnectionPlan::new(destination, None, Some("jumphost")).unwrap()
        )
        .is_err());
        assert_eq!(
            parse_host_logo(b"shellumi-os-v1\nNX-OS\n"),
            Some("os_cisco_nxos")
        );
    }

    #[test]
    fn darwin_uses_second_cpu_sample_and_link_layer_interface_totals() {
        let data = concat!(
            "shellumi-darwin-v1\n17179869184\n8\n\n--top--\n",
            "CPU usage: 30.0% user, 10.0% sys, 60.0% idle\n",
            "PhysMem: 6G used (1457M wired), 10G unused.\n",
            "CPU usage: 18.0% user, 4.0% sys, 78.0% idle\n",
            "PhysMem: 5.5G used (1457M wired), 10.5G unused.\n",
            "\n--network--\n",
            "Name Mtu Network Address Ipkts Ierrs Ibytes Opkts Oerrs Obytes Coll\n",
            "en0 1500 <Link#4> aa:bb:cc:dd:ee:ff 21 0 1294 39 0 5540 0\n",
            "en0 1500 192.0.2 192.0.2.14 21 - 1294 39 - 5540 -\n",
            "lo0 16384 <Link#1> 00:00:00:00:00:00 21 0 551 39 0 786 0\n",
        );
        let readings = PosixMetrics.parse(data.as_bytes()).unwrap();
        assert_eq!(readings.cores, 8);
        assert_eq!(readings.cpu_percent, Some(22.0));
        assert_eq!(
            readings.total_memory - readings.available_memory,
            5_905_580_032
        );
        assert_eq!(
            readings.interfaces,
            BTreeMap::from([("en0".into(), (1294, 5540))])
        );
        assert!(PosixMetrics
            .parse(data.replace("78.0% idle", "208.0% idle").as_bytes())
            .is_err());
    }

    #[test]
    fn metrics_send_only_a_generic_probe_to_unsupported_targets() {
        for response in [
            Ok(b"Cisco IOS XE Software, Version 17.09.04\r\n".to_vec()),
            Ok(b"unsupported\n".to_vec()),
            Ok(vec![0xff]),
            Err(CollectError::RemoteCommand),
        ] {
            let expected = match &response {
                Ok(_) => CollectError::UnsupportedPlatform,
                Err(error) => *error,
            };
            let mut calls = Vec::new();
            let result = collect_from(|command| {
                calls.push(command);
                response
            });
            assert_eq!(result.err(), Some(expected));
            assert_eq!(calls, vec![HOST_PROBE]);
            assert!(!calls[0].contains("show "));
        }
    }

    #[cfg(unix)]
    #[test]
    fn multiplex_passenger_has_no_secrets_and_socket_directory_is_owner_only() {
        use std::os::unix::fs::PermissionsExt;
        let destination = SshDestination::new("127.0.0.1", "fixture", 22).unwrap();
        let mut plan = ConnectionPlan::new(destination, None, None).unwrap();
        plan.password_ref = Some("env://SHELLUMI_TEST_NOT_A_REAL_SECRET".into());
        let socket = MonitorSocket::prepare(&plan).unwrap();
        assert_eq!(
            socket
                ._directory
                .path()
                .metadata()
                .unwrap()
                .permissions()
                .mode()
                & 0o777,
            0o700
        );
        let args = socket.probe_args(&plan.destination);
        assert!(args.iter().all(|arg| !arg.contains("SHELLUMI_TEST")));
        assert!(args.iter().any(|arg| arg == "ProxyCommand=/usr/bin/false"));
    }

    #[test]
    fn stale_probe_results_cannot_replace_a_new_session_with_the_same_scope() {
        let first = Arc::new(AtomicBool::new(false));
        let second = Arc::new(AtomicBool::new(false));
        assert!(request_current(&42, Some(&42), &first, Some(&first)));
        assert!(!request_current(&42, Some(&43), &first, Some(&first)));
        assert!(!request_current(&42, None, &first, Some(&first)));
        assert!(!request_current(&42, Some(&42), &first, Some(&second)));
        assert!(!request_current(&42, Some(&42), &first, None));
        first.store(true, Ordering::Relaxed);
        assert!(!request_current(&42, Some(&42), &first, Some(&first)));
    }

    #[test]
    fn os_probe_maps_only_whitelisted_kernel_and_distribution_ids() {
        assert_eq!(
            parse_host_logo(b"shellumi-os-v1\nLinux\nID=\"ubuntu\"\nID_LIKE=debian\n"),
            Some("os_ubuntu")
        );
        assert_eq!(
            parse_host_logo(b"shellumi-os-v1\nLinux\nID=opensuse-tumbleweed\n"),
            Some("os_opensuse")
        );
        assert_eq!(
            parse_host_logo(b"shellumi-os-v1\nLinux\nID=some-custom-vendor\n"),
            Some("os_linux")
        );
        assert_eq!(
            parse_host_logo(b"shellumi-os-v1\nLinux\n"),
            Some("os_linux")
        );
        assert_eq!(
            parse_host_logo(b"shellumi-os-v1\nDarwin\n"),
            Some("os_macos")
        );
        assert_eq!(
            parse_host_logo(b"shellumi-os-v1\r\nFreeBSD\r\n"),
            Some("os_freebsd")
        );
        assert_eq!(parse_host_logo(b"shellumi-os-v1\nSunOS\n"), None);
        assert_eq!(
            parse_host_logo(b"unsolicited banner\nshellumi-os-v1\nLinux\n"),
            None
        );
        assert_eq!(parse_host_logo(b"shellumi-os-v1\nLinux\nID=\xff"), None);
    }

    #[test]
    fn linux_collector_validates_payload_and_ignores_guest_and_loopback() {
        let raw = PosixMetrics.parse(FIXTURE.as_bytes()).unwrap();
        assert_eq!((raw.total_cpu, raw.idle_cpu, raw.cores), (931, 805, 1));
        assert_eq!(raw.total_memory, 4096 * 1024);
        assert_eq!(
            raw.interfaces,
            BTreeMap::from([("eth0".into(), (100, 200))])
        );
        assert!(matches!(
            PosixMetrics.parse(b"unsupported\n"),
            Err(CollectError::UnsupportedPlatform)
        ));
        assert!(PosixMetrics
            .parse(FIXTURE.replace("2048 kB", "8192 kB").as_bytes())
            .is_err());
    }

    #[test]
    fn rates_require_two_samples_and_ignore_reset_counters() {
        let now = Instant::now();
        let old = PosixMetrics.parse(FIXTURE.as_bytes()).unwrap();
        let mut current = PosixMetrics.parse(FIXTURE.as_bytes()).unwrap();
        let first = Reading::between(None, now, &current);
        assert_eq!(first.cpu, None);
        assert_eq!(first.network, None);
        current.total_cpu += 100;
        current.idle_cpu += 75;
        current.interfaces.insert("eth0".into(), (600, 450));
        let previous = Some((now, old));
        let then = now + Duration::from_secs(5);
        let next = Reading::between(previous.as_ref(), then, &current);
        assert_eq!(next.cpu, Some(25.0));
        assert_eq!(next.network, Some((100.0, 50.0)));
        current.interfaces.insert("eth0".into(), (0, 0));
        assert_eq!(
            Reading::between(previous.as_ref(), then, &current).network,
            None
        );
    }

    #[test]
    fn new_background_logins_get_fresh_tickets_and_stop_when_cancelled() {
        let plan = ConnectionPlan::new_vault_password(
            SshDestination::new("fixture.invalid", "operator", 22).unwrap(),
            None,
            shellumi_core::SecretString::new("fixture-monitor-password".into()),
        )
        .unwrap();
        let background = background_probe(&plan).unwrap();
        // The schedule retains no live helper ticket.
        assert!(background.environment.is_empty());
        let cancel = AtomicBool::new(false);
        for _ in 0..2 {
            let prepared = background.process_credentials(&cancel).unwrap().unwrap();
            let port = prepared
                .environment()
                .iter()
                .find(|(name, _)| name == "SHELLUMI_ASKPASS_VAULT_PORT")
                .unwrap()
                .1
                .parse()
                .unwrap();
            let ticket = prepared
                .environment()
                .iter()
                .find(|(name, _)| name == "SHELLUMI_ASKPASS_VAULT_TICKET")
                .unwrap()
                .1
                .clone();
            let ticket = shellumi_core::SecretString::new(ticket);
            assert_eq!(
                shellumi_core::ssh_password_handoff::receive_ssh_password(port, &ticket)
                    .unwrap()
                    .expose_secret(),
                "fixture-monitor-password"
            );
            assert!(
                shellumi_core::ssh_password_handoff::receive_ssh_password(port, &ticket).is_err()
            );
        }
        cancel.store(true, Ordering::Release);
        assert!(matches!(
            background.process_credentials(&cancel),
            Err(CollectError::Cancelled)
        ));
    }

    #[test]
    fn background_ssh_cannot_prompt_or_weaken_host_key_checks() {
        let destination =
            shellumi_core::SshDestination::new("example.invalid", "user", 22).unwrap();
        let plan = ConnectionPlan::new(destination, None, None).unwrap();
        let args = probe_arguments(&plan).unwrap();
        assert!(args.contains(&"StrictHostKeyChecking=yes".to_owned()));
        assert!(!args.contains(&"StrictHostKeyChecking=ask".to_owned()));
        assert!(args.contains(&"BatchMode=yes".to_owned()));
        let mut blocked = plan;
        blocked.password_ref = Some("env://TEST_SECRET".into());
        assert_eq!(probe_arguments(&blocked), Err(CollectError::Unsupported));
    }
}
