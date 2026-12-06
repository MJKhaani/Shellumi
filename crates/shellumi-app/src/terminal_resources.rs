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
        atomic::{AtomicBool, Ordering},
        Arc,
    },
    time::{Duration, Instant},
};

const MAX_HISTORY: usize = 20;
const MAX_OUTPUT: usize = 128 * 1024;
const PROBE_TIMEOUT: Duration = Duration::from_secs(8);
const LINUX_PROBE: &str = "if [ \"$(uname -s)\" != Linux ]; then printf 'unsupported\\n'; exit 0; fi; printf 'shellumi-linux-v1\\n'; cat /proc/stat && printf '\\n--memory--\\n' && cat /proc/meminfo && printf '\\n--network--\\n' && cat /proc/net/dev";

const MAX_LOGO_OUTPUT: usize = 4 * 1024;
const MAX_LOGO_CACHE: usize = 128;
const OS_PROBE: &str = concat!(
    r#"kernel=$(uname -s 2>/dev/null) || exit 1; printf 'shellumi-os-v1\n%s\n' "$kernel"; "#,
    r#"if [ "$kernel" = Linux ] && [ -r /etc/os-release ]; then cat /etc/os-release; fi"#
);

#[derive(Clone)]
struct TerminalPlan {
    args: Result<Arc<[String]>, CollectError>,
    saved_destination: SshDestination,
    host_revision: u64,
}

#[derive(Clone, Eq, PartialEq)]
struct LogoKey {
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
        let cpu = old.and_then(|(_, old)| {
            let total = new.total_cpu.checked_sub(old.total_cpu)?;
            let idle = new.idle_cpu.checked_sub(old.idle_cpu)?;
            (total > 0 && idle <= total).then(|| 100.0 * (total - idle) as f64 / total as f64)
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
    Timeout,
    Cancelled,
}

impl CollectError {
    fn message(self) -> &'static str {
        match self {
            Self::Unsupported => {
                "Needs a Linux host and direct SSH with noninteractive key authentication."
            }
            Self::Connection => {
                "SSH metrics connection failed. Check the saved key and known-host entry."
            }
            Self::InvalidMetrics => "Host did not return supported Linux counters.",
            Self::Timeout => "Metrics request timed out.",
            Self::Cancelled => "Metrics request stopped.",
        }
    }
}

trait Collector {
    fn command(&self) -> &'static str;
    fn parse(&self, output: &[u8]) -> Result<Counters, CollectError>;
}

struct LinuxProc;

impl Collector for LinuxProc {
    fn command(&self) -> &'static str {
        LINUX_PROBE
    }

    fn parse(&self, output: &[u8]) -> Result<Counters, CollectError> {
        let invalid = CollectError::InvalidMetrics;
        let output = std::str::from_utf8(output).map_err(|_| invalid)?;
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
            cores,
            total_memory,
            available_memory,
            interfaces,
        })
    }
}

fn probe_arguments(plan: &ConnectionPlan) -> Result<Vec<String>, CollectError> {
    if plan.uses_askpass() || plan.jump_host.is_some() {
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
    let mut child = shellumi_core::process::background_command("ssh")
        .args(args)
        .arg(command)
        .env("SSH_ASKPASS_REQUIRE", "never")
        .env_remove("SSH_ASKPASS")
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .map_err(|_| CollectError::Connection)?;
    let Some(stdout) = child.stdout.take() else {
        let _ = child.kill();
        let _ = child.wait();
        return Err(CollectError::Connection);
    };
    let read = std::thread::spawn(move || {
        let mut output = Vec::new();
        stdout.take((limit + 1) as u64).read_to_end(&mut output)?;
        Ok::<_, std::io::Error>(output)
    });
    let started = Instant::now();
    let result = loop {
        if cancel.load(Ordering::Relaxed) {
            break Err(CollectError::Cancelled);
        }
        match child.try_wait() {
            Ok(Some(status)) if status.success() => break Ok(()),
            Ok(Some(_)) | Err(_) => break Err(CollectError::Connection),
            Ok(None) if started.elapsed() >= timeout => break Err(CollectError::Timeout),
            Ok(None) => std::thread::sleep(Duration::from_millis(40)),
        }
    };
    if result.is_err() {
        let _ = child.kill();
        let _ = child.wait();
    }
    let output = read.join().map_err(|_| CollectError::Connection)?;
    result?;
    let output = output.map_err(|_| CollectError::Connection)?;
    if output.len() > limit {
        return Err(CollectError::InvalidMetrics);
    }
    Ok(output)
}

fn collect(args: &[String], cancel: &AtomicBool) -> Result<(Instant, Counters), CollectError> {
    let collector = LinuxProc;
    let payload = probe_output(args, collector.command(), MAX_OUTPUT, cancel)?;
    Ok((Instant::now(), collector.parse(&payload)?))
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
        if !hosts.iter().any(|saved| {
            saved.id == host && saved.protocol() == shellumi_core::ConnectionProtocol::Ssh
        }) {
            return None;
        }
        Some(Scope {
            vault: self.active_vault_id.clone(),
            vault_generation: self.vault_load_generation,
            host,
            host_revision: self
                .connection_ops
                .host_revisions
                .get(&host)
                .copied()
                .unwrap_or(0),
            interval: self
                .terminal_resources_interval()
                .clamp(Duration::from_secs(5), Duration::from_secs(300)),
            args: self.terminal_resources.plans.get(&pane.id)?.args.clone(),
        })
    }

    /// Pin the collector to the validated SSH plan used to start this pane.
    /// Never resolve a later host edit into an already-open SSH session.
    pub(crate) fn register_terminal_resource_plan(
        &mut self,
        pane_id: u64,
        plan: &ConnectionPlan,
        host: &SavedHost,
    ) {
        self.terminal_resources.plans.insert(
            pane_id,
            TerminalPlan {
                args: probe_arguments(plan).map(Arc::from),
                saved_destination: host.destination.clone(),
                host_revision: self
                    .connection_ops
                    .host_revisions
                    .get(&host.id)
                    .copied()
                    .unwrap_or(0),
            },
        );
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
        if state.cached.iter().any(|(cached, _)| *cached == key) {
            return;
        }
        let cancel = Arc::new(AtomicBool::new(false));
        state.in_flight = Some((key.clone(), generation, cancel.clone()));
        cx.spawn(async move |weak, cx| {
            let args = key.args.clone();
            let task_cancel = cancel.clone();
            let result = cx
                .background_executor()
                .spawn(async move {
                    probe_output(&args, OS_PROBE, MAX_LOGO_OUTPUT, &task_cancel)
                        .map(|data| parse_host_logo(&data))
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
                    Err(CollectError::Cancelled) => return,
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
        let Ok(args) = scope.args.clone() else {
            self.terminal_resources.status = Some(CollectError::Unsupported.message());
            return;
        };
        let cancel = Arc::new(AtomicBool::new(false));
        self.terminal_resources.cancel = Some(cancel.clone());
        cx.spawn(async move |weak, cx| loop {
            if cancel.load(Ordering::Relaxed) {
                return;
            }
            let args = args.clone();
            let request_cancel = cancel.clone();
            let result = cx
                .background_executor()
                .spawn(async move { collect(&args, &request_cancel) })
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
                    Ok((now, counters)) => {
                        let reading = Reading::between(monitor.previous.as_ref(), now, &counters);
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
                    Err(err) => {
                        tracing::debug!(reason = ?err, "Terminal resource probe unavailable");
                        monitor.status = Some(err.message());
                        monitor.previous = None;
                        monitor.failures = monitor.failures.saturating_add(1);
                        if err == CollectError::Unsupported {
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
            None => bar().child(status.unwrap_or_else(|| "Waiting for host resources…".into())),
        })
    }
}

fn bar() -> Div {
    div()
        .flex()
        .flex_wrap()
        .items_center()
        .gap_2()
        .rounded_md()
        .px_2()
        .py_1()
        .bg(theme::rgb(theme::ShellumiTheme::SURFACE))
        .text_xs()
        .text_color(theme::text_secondary())
}

fn metric(
    id: &'static str,
    label: String,
    details: String,
    values: impl Iterator<Item = Option<f64>>,
    maximum: f64,
) -> impl gpui::IntoElement {
    use gpui::prelude::*;
    let details: SharedString = details.into();
    let graph = div()
        .flex()
        .items_end()
        .gap(px(1.0))
        .h(px(13.0))
        .children(values.map(|value| {
            let height = value.map_or(1.0, |v| (v / maximum * 13.0).clamp(1.0, 13.0) as f32);
            div()
                .w(px(2.0))
                .h(px(height))
                .rounded_sm()
                .bg(if value.is_some() {
                    theme::accent_blue()
                } else {
                    theme::text_secondary()
                })
        }));
    div()
        .id(id)
        .flex()
        .items_center()
        .gap_1()
        .px_1()
        .child(label)
        .child(graph)
        .tooltip(move |_, cx| cx.new(|_| AppTooltip(details.clone())).into())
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
    let cpu = now.cpu.map_or("—".into(), |value| format!("{value:.0}%"));
    let ram = bytes(now.memory_used as f64, false);
    let total = bytes(now.memory_total as f64, false);
    let network = now.network.map_or("—".into(), |(rx, tx)| {
        format!("↓ {} ↑ {}", bytes(rx, true), bytes(tx, true))
    });
    let net_scale = history
        .iter()
        .filter_map(|r| r.network)
        .map(|(rx, tx)| rx + tx)
        .fold(1.0, f64::max);
    let mut row = bar()
        .child(metric("resources-cpu", format!("CPU {cpu}"), format!("CPU utilization: {cpu} · {} logical cores", now.cores), history.iter().map(|r| r.cpu), 100.0))
        .child(metric("resources-memory", format!("RAM {ram}/{total}"), format!("Physical memory: {ram} used / {total} total"), history.iter().map(|r| Some(100.0 * r.memory_used as f64 / r.memory_total as f64)), 100.0))
        .child(metric("resources-network", format!("NET {network}"), format!("Interface traffic: {network} · {} non-loopback interfaces · chart shows total RX + TX", now.interfaces), history.iter().map(|r| r.network.map(|(rx, tx)| rx + tx)), net_scale));
    if let Some(status) = status {
        row = row.child(status);
    }
    row
}

pub(crate) fn terminal_resources_preview() -> Div {
    let history: VecDeque<_> = [17.0, 22.0, 32.0, 20.0, 27.0, 38.0, 30.0, 23.0]
        .into_iter()
        .map(|cpu| Reading {
            cpu: Some(cpu),
            cores: 8,
            memory_used: 3_435_973_837 + (cpu as u64 * 13_000_000),
            memory_total: 8 * 1024 * 1024 * 1024,
            network: Some((cpu * 65_000.0, cpu * 9_800.0)),
            interfaces: 2,
        })
        .collect();
    resources_bar(&history, &history[history.len() - 1], None)
}

#[cfg(all(test, target_os = "linux"))]
mod acceptance;

#[cfg(test)]
mod tests {
    use super::*;

    const FIXTURE: &str = "shellumi-linux-v1\ncpu 100 0 20 800 5 1 2 3 10 5\ncpu0 100 0 20 800\n\n--memory--\nMemTotal: 4096 kB\nMemAvailable: 2048 kB\n\n--network--\n lo: 500 0 0 0 0 0 0 0 800\n eth0: 100 0 0 0 0 0 0 0 200\n";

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
        let raw = LinuxProc.parse(FIXTURE.as_bytes()).unwrap();
        assert_eq!((raw.total_cpu, raw.idle_cpu, raw.cores), (931, 805, 1));
        assert_eq!(raw.total_memory, 4096 * 1024);
        assert_eq!(
            raw.interfaces,
            BTreeMap::from([("eth0".into(), (100, 200))])
        );
        assert!(matches!(
            LinuxProc.parse(b"unsupported\n"),
            Err(CollectError::Unsupported)
        ));
        assert!(LinuxProc
            .parse(FIXTURE.replace("2048 kB", "8192 kB").as_bytes())
            .is_err());
    }

    #[test]
    fn rates_require_two_samples_and_ignore_reset_counters() {
        let now = Instant::now();
        let old = LinuxProc.parse(FIXTURE.as_bytes()).unwrap();
        let mut current = LinuxProc.parse(FIXTURE.as_bytes()).unwrap();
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
