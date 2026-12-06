//! Opt-in host metrics and OS detection over separate, noninteractive SSH commands.
use crate::{HostState, SavedHost, SessionKind, Shellumi};
use gpui::{div, px, Context, Div, ParentElement, SharedString, Styled};
use shellumi_core::{connection::ConnectionPlan, SshDestination};
use shellumi_ui::{components::button::AppTooltip, theme};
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
const HOST_PROBE: &str = concat!(
    r#"LC_ALL=C; export LC_ALL; case "$(uname -s)" in "#,
    r#"Linux) printf 'shellumi-linux-v1\n'; cat /proc/stat && printf '\n--memory--\n' && cat /proc/meminfo && printf '\n--network--\n' && cat /proc/net/dev;; "#,
    r#"Darwin) printf 'shellumi-darwin-v1\n'; /usr/sbin/sysctl -n hw.memsize hw.logicalcpu && printf '\n--top--\n' && /usr/bin/top -l 2 -s 1 -n 0 && printf '\n--network--\n' && /usr/sbin/netstat -ibn;; "#,
    r#"*) printf 'unsupported\n';; esac"#,
);
const IOS_VERSION: &str = "show version | include ^Cisco IOS";
const IOS_CPU: &str = "show processes cpu | include CPU utilization";
const IOS_MEMORY: &str = "show memory statistics | include ^Processor";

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
    saved_destination: SshDestination,
    host_revision: u64,
    socket: Option<MonitorSocket>,
    vault: String,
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
    args: Result<Arc<[String]>, CollectError>,
}

#[derive(Default)]
pub(crate) struct TerminalResources {
    plans: BTreeMap<u64, TerminalPlan>,
    logos: LogoDetection,
    scope: Option<Scope>,
    cancel: Option<Arc<AtomicBool>>,
    previous: Option<(Instant, Counters)>,
    history: VecDeque<Reading>,
    last_sample: Option<Instant>,
    status: Option<&'static str>,
    failures: u32,
}

impl TerminalResources {
    fn reset(&mut self) {
        let plans = std::mem::take(&mut self.plans);
        let logos = std::mem::take(&mut self.logos);
        *self = Self::default();
        self.plans = plans;
        self.logos = logos;
    }
}

impl Drop for TerminalResources {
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
    RemoteCommand,
    AdjunctRefused,
    AdjunctBusy,
    AwaitingSsh,
    IosCountersUnavailable,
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
            Self::InvalidMetrics => "The host did not return recognized resource counters.",
            Self::RemoteCommand => "The host did not accept a noninteractive SSH command channel.",
            Self::AdjunctRefused => "This SSH session refused an extra channel. Monitoring stopped for this terminal.",
            Self::AdjunctBusy => "Waiting for the other SSH probe.",
            Self::AwaitingSsh => "Waiting for the terminal to finish SSH authentication.",
            Self::IosCountersUnavailable => "Cisco IOS detected, but its SSH account or software did not provide the required CPU and memory counters.",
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
        let output = std::str::from_utf8(output).map_err(|_| invalid)?;
        if output.starts_with("shellumi-darwin-v1\n") {
            return darwin_counters(output).ok_or(invalid);
        }
        if output.trim() == "unsupported" {
            return Err(CollectError::Unsupported);
        }
        let output = output.strip_prefix("shellumi-linux-v1\n").ok_or(invalid)?;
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

fn ios_capable(data: &[u8]) -> bool {
    std::str::from_utf8(data).is_ok_and(|data| {
        data.lines().any(|line| {
            line.trim_start().starts_with("Cisco IOS Software,")
                || line.trim_start().starts_with("Cisco IOS XE Software,")
        })
    })
}

fn ios_counters(cpu: &[u8], memory: &[u8]) -> Option<Counters> {
    let cpu = std::str::from_utf8(cpu).ok()?;
    let cpu = cpu.lines().find_map(|line| {
        let rest = line
            .trim_start()
            .strip_prefix("CPU utilization for five seconds:")?;
        percent(rest.split_once('%')?.0)
    })?;
    let memory = std::str::from_utf8(memory).ok()?;
    let (total_memory, available_memory) = memory.lines().find_map(|line| {
        let line = line.trim_start();
        if let Some(fields) = line.strip_prefix("Processor Pool Total:") {
            let total: u64 = fields.split_whitespace().next()?.parse().ok()?;
            let used: u64 = fields
                .split_once("Used:")?
                .1
                .split_whitespace()
                .next()?
                .parse()
                .ok()?;
            let free: u64 = fields
                .split_once("Free:")?
                .1
                .split_whitespace()
                .next()?
                .parse()
                .ok()?;
            return (total > 0 && used.checked_add(free) == Some(total)).then_some((total, free));
        }
        let mut fields = line.split_whitespace();
        if fields.next()? != "Processor" {
            return None;
        }
        let head = fields.next()?;
        if !head.bytes().all(|byte| byte.is_ascii_hexdigit()) {
            return None;
        }
        let total: u64 = fields.next()?.parse().ok()?;
        let used: u64 = fields.next()?.parse().ok()?;
        let free: u64 = fields.next()?.parse().ok()?;
        (total > 0 && used.checked_add(free) == Some(total)).then_some((total, free))
    })?;
    Some(Counters {
        total_cpu: 0,
        idle_cpu: 0,
        cpu_percent: Some(cpu),
        cores: 0,
        total_memory,
        available_memory,
        interfaces: BTreeMap::new(),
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
        .env("SSH_ASKPASS_REQUIRE", "never")
        .env_remove("SSH_ASKPASS")
        .env("LC_ALL", "C")
        .stdin(Stdio::null())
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
            line.trim_start()
                .starts_with("exec request failed on channel")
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

#[derive(Clone, Copy, Eq, PartialEq)]
enum CollectorProfile {
    Posix,
    Ios,
}

fn ios_readings(args: &[String], cancel: &AtomicBool) -> Result<Counters, CollectError> {
    let cpu = probe_output(args, IOS_CPU, MAX_LOGO_OUTPUT, cancel);
    let cpu = match cpu {
        Err(CollectError::RemoteCommand) => return Err(CollectError::IosCountersUnavailable),
        result => result?,
    };
    let memory = match probe_output(args, IOS_MEMORY, MAX_LOGO_OUTPUT, cancel) {
        Err(CollectError::RemoteCommand) => return Err(CollectError::IosCountersUnavailable),
        result => result?,
    };
    ios_counters(&cpu, &memory).ok_or(CollectError::IosCountersUnavailable)
}

fn collect_profile(
    args: &[String],
    cancel: &AtomicBool,
    selected: Option<CollectorProfile>,
) -> Result<(Instant, Counters, CollectorProfile), CollectError> {
    if selected == Some(CollectorProfile::Ios) {
        return Ok((
            Instant::now(),
            ios_readings(args, cancel)?,
            CollectorProfile::Ios,
        ));
    }
    let collector = PosixMetrics;
    match probe_output(args, collector.command(), MAX_OUTPUT, cancel) {
        Ok(payload) => match collector.parse(&payload) {
            Ok(counters) => return Ok((Instant::now(), counters, CollectorProfile::Posix)),
            Err(err) if selected.is_some() || payload.starts_with(b"shellumi-") => return Err(err),
            Err(CollectError::Unsupported | CollectError::InvalidMetrics) => {}
            Err(err) => return Err(err),
        },
        Err(CollectError::RemoteCommand) if selected.is_none() => {}
        Err(error) => return Err(error),
    }

    // A second, benign probe identifies IOS explicitly. Never send more IOS
    // commands just because a Unix command or authentication failed.
    let version = probe_output(args, IOS_VERSION, MAX_LOGO_OUTPUT, cancel)?;
    if !ios_capable(&version) {
        return Err(CollectError::Unsupported);
    }
    let counters = ios_readings(args, cancel)?;
    Ok((Instant::now(), counters, CollectorProfile::Ios))
}

#[cfg(all(test, target_os = "linux"))]
fn collect(args: &[String], cancel: &AtomicBool) -> Result<(Instant, Counters), CollectError> {
    collect_profile(args, cancel, None).map(|(now, counters, _)| (now, counters))
}

fn parse_host_logo(output: &[u8]) -> Option<&'static str> {
    let output = std::str::from_utf8(output).ok()?;
    let mut lines = output.lines();
    if lines.next()? != "shellumi-os-v1" {
        return None;
    }
    match lines.next()? {
        "Darwin" => Some("os_macos"),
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
    fn terminal_resources_scope(&self) -> Option<Scope> {
        if !self.terminal_resources_enabled()
            || self.page.is_some()
            || self.unlock_vault_modal.is_some()
            || self.setup_wizard_modal.is_some()
            || !self.active_vault_keys.contains_key(&self.active_vault_id)
        {
            return None;
        }
        let tab = self.active_tab_idx.and_then(|index| self.tabs.get(index))?;
        let pane = tab.panes.get(tab.active_pane_idx)?;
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
            args: plan.args.clone(),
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
            None => probe_arguments(plan).map(Arc::from),
        };
        self.terminal_resources.plans.insert(
            pane_id,
            TerminalPlan {
                adjunct: AdjunctGate::default(),
                args,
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
        if self
            .terminal_resources
            .scope
            .as_ref()
            .is_some_and(|scope| scope.vault == vault)
        {
            self.terminal_resources.reset();
        }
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
        self.sync_host_logo_detection(cx);
        let desired = self.terminal_resources_scope();
        if self.terminal_resources.scope == desired {
            return;
        }
        self.terminal_resources.reset();
        let Some(scope) = desired else { return };
        self.terminal_resources.scope = Some(scope.clone());
        if scope.adjunct.refusal_latched() {
            self.terminal_resources.status = Some(CollectError::AdjunctRefused.message());
            return;
        }
        let Ok(args) = scope.args.clone() else {
            self.terminal_resources.status = Some(CollectError::Unsupported.message());
            return;
        };
        let cancel = Arc::new(AtomicBool::new(false));
        self.terminal_resources.cancel = Some(cancel.clone());
        cx.spawn(async move |weak, cx| {
            let mut profile = None;
            loop {
                if cancel.load(Ordering::Relaxed) {
                    return;
                }
                let args = args.clone();
                let adjunct = scope.adjunct.clone();
                let request_cancel = cancel.clone();
                let result = cx
                    .background_executor()
                    .spawn(async move {
                        adjunct.run(&request_cancel, || {
                            collect_profile(&args, &request_cancel, profile)
                        })
                    })
                    .await;
                let delay = weak.update(cx, |app, cx| {
                    if !request_current(
                        &scope,
                        app.terminal_resources_scope().as_ref(),
                        &cancel,
                        app.terminal_resources.cancel.as_ref(),
                    ) {
                        return None;
                    }
                    let monitor = &mut app.terminal_resources;
                    match result {
                        Ok((now, counters, detected)) => {
                            profile = Some(detected);
                            let reading =
                                Reading::between(monitor.previous.as_ref(), now, &counters);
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
                            monitor.status = Some(CollectError::AwaitingSsh.message());
                            monitor.previous = None;
                            monitor.failures = 0;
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
                                    | CollectError::IosCountersUnavailable
                            ) {
                                cx.notify();
                                return None;
                            }
                        }
                    }
                    cx.notify();
                    Some(scope.interval.saturating_mul(1 << monitor.failures.min(4)))
                });
                let Ok(Some(delay)) = delay else { return };
                cx.background_executor().timer(delay).await;
            }
        })
        .detach();
    }

    pub(crate) fn render_terminal_resources(&self) -> Option<Div> {
        let monitor = &self.terminal_resources;
        monitor.scope.as_ref()?;
        let status = monitor.status.map(|error| match monitor.last_sample {
            Some(at) => format!("Stale · {}s ago · {error}", at.elapsed().as_secs()),
            None => error.to_owned(),
        });
        Some(match monitor.history.back() {
            Some(reading) => resources_bar(&monitor.history, reading, status),
            None => empty_bar(status.unwrap_or_else(|| "Waiting for host resources…".into())),
        })
    }
}

fn bar() -> Div {
    div()
        .w_full()
        .min_w_0()
        .h(px(24.0))
        .flex_none()
        .overflow_hidden()
        .rounded_md()
        .px_1()
        .bg(theme::rgb(theme::ShellumiTheme::SURFACE))
        .text_xs()
        .text_color(theme::text_secondary())
}

fn empty_bar(status: String) -> Div {
    use gpui::prelude::*;
    let status: SharedString = status.into();
    let details = status.clone();
    bar().child(
        div()
            .id("resources-status")
            .w_full()
            .h_full()
            .flex()
            .items_center()
            .px_1()
            .child(
                div()
                    .flex_1()
                    .min_w_0()
                    .overflow_hidden()
                    .whitespace_nowrap()
                    .child(status),
            )
            .tooltip(move |_, cx| cx.new(|_| AppTooltip(details.clone())).into()),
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
        |_, _, _| (),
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
                        graph_acceptance::record_stroke(plot.size.width);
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

fn resources_bar(history: &VecDeque<Reading>, now: &Reading, status: Option<String>) -> Div {
    let percentage = |value: Option<f64>| value.map_or("—".to_owned(), |v| format!("{v:.0}%"));
    let cpu = percentage(now.cpu);
    let memory = percentage(memory_percentage(now.memory_used, now.memory_total));
    let ram = bytes(now.memory_used as f64, false);
    let total = bytes(now.memory_total as f64, false);
    let net_details = match now.network {
        Some((rx, tx)) => format!(
            "Interface traffic: ↓ {} ↑ {} · {} non-loopback interfaces · chart shows total RX + TX",
            bytes(rx, true),
            bytes(tx, true),
            now.interfaces,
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
    bar()
        .grid()
        .grid_cols(3)
        .gap_1()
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
            with_status(format!("Reported memory: {ram} used / {total} total")),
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
    resources_bar(&history, &history[history.len() - 1], None)
}

#[cfg(test)]
mod resource_bar_tests {
    use super::*;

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
    fn ios_requires_explicit_identity_and_supported_cpu_and_processor_pool() {
        assert!(ios_capable(b"Cisco IOS XE Software, Version 17.09.04\r\n"));
        assert!(ios_capable(
            b"Cisco IOS Software, C2960 Software (C2960-LANBASEK9-M)\r\n"
        ));
        assert!(!ios_capable(b"FreeBSD\nCisco IOS-like banner\n"));
        let counters = ios_counters(
            b"CPU utilization for five seconds: 21%/3%; one minute: 12%; five minutes: 7%\r\n",
            b"Processor 017B1658 409600 102400 307200 300000 290000\r\n",
        )
        .unwrap();
        let reading = Reading::between(None, Instant::now(), &counters);
        assert_eq!(reading.cpu, Some(21.0));
        assert_eq!(reading.memory_used, 102_400);
        assert_eq!(reading.network, None);
        assert!(ios_counters(
            b"Total CPU utilization for five seconds: 7%; one minute: 5%",
            b"Processor Pool Total: 409600 Used: 102400 Free: 307200",
        )
        .is_none()); // no substitution for a different CPU format
        assert!(ios_counters(
            b"CPU utilization for five seconds: 7%/0%; one minute: 5%",
            b"Processor Pool Total: 409600 Used: 102400 Free: 307200",
        )
        .is_some());
        assert!(ios_counters(
            b"CPU utilization for five seconds: 220%/0%",
            b"Processor Pool Total: 409600 Used: 102400 Free: 1",
        )
        .is_none());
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
            Err(CollectError::Unsupported)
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
