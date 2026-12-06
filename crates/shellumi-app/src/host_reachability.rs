//! Optional, local ICMP checks for the active saved Hosts inventory.

use std::collections::{BTreeSet, HashMap, HashSet};
use std::net::IpAddr;
use std::process::{ExitStatus, Stdio};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

use gpui::{div, prelude::*, px, Animation, AnimationExt, AnyElement, Context, Div, SharedString};
use shellumi_ui::components::button::AppTooltip;
use shellumi_ui::theme::{success, text_secondary, text_tertiary, warning};

use crate::{ConnectionProtocol, HostState, SavedHost, Shellumi};

const MAX_IN_FLIGHT: usize = 4;
const SCHEDULER_TICK: Duration = Duration::from_millis(250);
const PROCESS_TIMEOUT: Duration = Duration::from_secs(3);
const MIN_INTERVAL: Duration = Duration::from_secs(15);
const MAX_INTERVAL: Duration = Duration::from_secs(600);
const HEARTBEAT_DURATION: Duration = Duration::from_millis(760);

#[derive(Clone, Debug, PartialEq, Eq)]
struct Scope {
    vault: String,
    load_generation: u64,
    interval: Duration,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Reachability {
    Unchecked,
    Reply,
    NoReply,
    Unavailable,
}

impl Reachability {
    fn text(self) -> &'static str {
        match self {
            Self::Unchecked => "ICMP: Not checked yet",
            Self::Reply => "ICMP: Echo reply received",
            Self::NoReply => {
                "ICMP: No echo reply. ICMP may be blocked; services can still be reachable."
            }
            Self::Unavailable => {
                "ICMP: Check unavailable. The address, route, or local ping support may not work."
            }
        }
    }
}

#[derive(Clone, Copy)]
struct Sample {
    state: Reachability,
    checked: Instant,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Heartbeat {
    state: Reachability,
    pulse: bool,
}

impl Heartbeat {
    fn from_sample(sample: Option<&Sample>, now: Instant, interval: Duration) -> Self {
        let fresh = sample.map(|sample| (sample, now.saturating_duration_since(sample.checked)));
        match fresh {
            Some((sample, age)) if age <= interval.saturating_mul(2) => Self {
                state: sample.state,
                pulse: sample.state == Reachability::Reply && age < HEARTBEAT_DURATION,
            },
            _ => Self {
                state: Reachability::Unchecked,
                pulse: false,
            },
        }
    }
}

#[derive(Default)]
pub(crate) struct HostReachability {
    scope: Option<Scope>,
    cancelled: Option<Arc<AtomicBool>>,
    targets: Vec<String>,
    samples: HashMap<String, Sample>,
    pending: HashSet<String>,
    cursor: usize,
}

impl Drop for HostReachability {
    fn drop(&mut self) {
        self.cancel();
    }
}

impl HostReachability {
    fn cancel(&mut self) {
        if let Some(cancelled) = self.cancelled.take() {
            cancelled.store(true, Ordering::Release);
        }
    }

    fn reset(&mut self) {
        self.cancel();
        self.scope = None;
        self.targets.clear();
        self.samples.clear();
        self.pending.clear();
        self.cursor = 0;
    }

    fn replace_targets(&mut self, targets: Vec<String>) {
        if targets.is_empty() {
            self.reset();
            return;
        }
        if targets == self.targets {
            return;
        }
        self.samples
            .retain(|target, _| targets.binary_search(target).is_ok());
        self.targets = targets;
        self.cursor = 0;
    }

    fn due(&mut self, now: Instant, interval: Duration) -> Vec<String> {
        let len = self.targets.len();
        let mut due = Vec::new();
        for _ in 0..len {
            if self.pending.len() >= MAX_IN_FLIGHT {
                break;
            }
            let target = &self.targets[self.cursor];
            self.cursor = (self.cursor + 1) % len;
            if self.pending.contains(target)
                || self
                    .samples
                    .get(target)
                    .is_some_and(|sample| now.saturating_duration_since(sample.checked) < interval)
            {
                continue;
            }
            self.pending.insert(target.clone());
            due.push(target.clone());
        }
        due
    }
}

/// A single DNS name or unscoped unicast IP, never a CLI option, URL, or list.
fn checked_target(input: &str) -> Option<String> {
    let address = input
        .strip_prefix('[')
        .and_then(|rest| rest.strip_suffix(']'))
        .unwrap_or(input);
    if let Ok(ip) = address.parse::<IpAddr>() {
        let valid = match ip {
            IpAddr::V4(ip) => !ip.is_unspecified() && !ip.is_multicast() && !ip.is_broadcast(),
            IpAddr::V6(ip) => {
                !ip.is_unspecified()
                    && !ip.is_multicast()
                    && !ip.is_unicast_link_local()
                    && ip.to_ipv4_mapped().is_none_or(|v4| {
                        !v4.is_unspecified() && !v4.is_multicast() && !v4.is_broadcast()
                    })
            }
        };
        return valid.then(|| ip.to_string());
    }
    let dns = address.strip_suffix('.').unwrap_or(address);
    if address != input
        || dns.is_empty()
        || dns.len() > 253
        || !dns.bytes().any(|byte| byte.is_ascii_alphabetic())
        || !dns.split('.').all(|label| {
            !label.is_empty()
                && label.len() <= 63
                && !label.starts_with('-')
                && !label.ends_with('-')
                && label
                    .bytes()
                    .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-')
        })
    {
        return None;
    }
    Some(input.to_ascii_lowercase())
}

fn direct_network_host(host: &SavedHost) -> bool {
    // ICMP originates here, not inside an SSH jump host.
    !matches!(
        host.protocol(),
        ConnectionProtocol::Serial | ConnectionProtocol::Local
    ) && host
        .jump_host
        .as_deref()
        .is_none_or(|jump| jump.trim().is_empty())
}

fn target_for_host(host: &SavedHost) -> Option<String> {
    direct_network_host(host)
        .then(|| checked_target(host.destination.host()))
        .flatten()
}

impl Shellumi {
    fn reachability_scope(&self) -> Option<Scope> {
        if !self.host_reachability_enabled()
            || !matches!(&self.hosts, HostState::Loaded(_))
            || !self.active_vault_keys.contains_key(&self.active_vault_id)
            || !matches!(self.page, None | Some("Hosts"))
            || self.active_tab_idx.is_some()
            || self.setup_wizard_modal.is_some()
            || self.unlock_vault_modal.is_some()
            || self
                .available_vaults
                .iter()
                .any(|vault| vault.id == self.active_vault_id && vault.is_locked)
        {
            return None;
        }
        Some(Scope {
            vault: self.active_vault_id.clone(),
            load_generation: self.vault_load_generation,
            interval: self
                .host_reachability_interval()
                .clamp(MIN_INTERVAL, MAX_INTERVAL),
        })
    }

    pub(crate) fn reconcile_host_reachability(&mut self, cx: &mut Context<Self>) {
        let scope = self.reachability_scope();
        if self.host_reachability.scope != scope {
            self.host_reachability.reset();
        }
        let Some(scope) = scope else { return };
        if let HostState::Loaded(hosts) = &self.hosts {
            self.host_reachability.replace_targets(
                hosts
                    .iter()
                    .filter_map(target_for_host)
                    .collect::<BTreeSet<_>>()
                    .into_iter()
                    .collect(),
            );
        }
        if self.host_reachability.targets.is_empty() {
            return;
        }
        if self.host_reachability.scope.is_some() {
            return;
        }
        self.host_reachability.scope = Some(scope.clone());
        let cancelled = Arc::new(AtomicBool::new(false));
        self.host_reachability.cancelled = Some(cancelled.clone());
        tracing::debug!(
            interval_secs = scope.interval.as_secs(),
            "Started saved-host ICMP checks"
        );
        cx.spawn(async move |app, cx| loop {
            let result = app.update(cx, |app, cx| {
                if cancelled.load(Ordering::Acquire) {
                    return false;
                }
                if app.reachability_scope().as_ref() != Some(&scope) {
                    app.host_reachability.reset();
                    tracing::debug!("Stopped saved-host ICMP checks after context change");
                    return false;
                }
                if app.host_reachability.targets.is_empty() {
                    app.host_reachability.reset();
                    return false;
                }
                for target in app.host_reachability.due(Instant::now(), scope.interval) {
                    app.check_saved_host(target, scope.clone(), cancelled.clone(), cx);
                }
                true
            });
            if !matches!(result, Ok(true)) {
                cancelled.store(true, Ordering::Release);
                return;
            }
            cx.background_executor().timer(SCHEDULER_TICK).await;
        })
        .detach();
    }

    fn check_saved_host(
        &self,
        target: String,
        scope: Scope,
        cancelled: Arc<AtomicBool>,
        cx: &mut Context<Self>,
    ) {
        let executor = cx.background_executor().clone();
        let task = executor.spawn({
            let target = target.clone();
            let cancelled = cancelled.clone();
            let executor = executor.clone();
            async move { ping(&target, &cancelled, &executor).await }
        });
        cx.spawn(async move |app, cx| {
            let state = task.await;
            let _ = app.update(cx, |app, cx| {
                if cancelled.load(Ordering::Acquire)
                    || app.reachability_scope().as_ref() != Some(&scope)
                {
                    return;
                }
                let monitor = &mut app.host_reachability;
                monitor.pending.remove(&target);
                if monitor.targets.binary_search(&target).is_ok() {
                    if let Some(state) = state {
                        monitor.samples.insert(
                            target,
                            Sample {
                                state,
                                checked: Instant::now(),
                            },
                        );
                        cx.notify();
                    }
                }
            });
        })
        .detach();
    }

    /// Decorate the existing host icon without moving its label or owning row input.
    pub(crate) fn inventory_reachability_icon(
        &self,
        host: &SavedHost,
        icon: AnyElement,
    ) -> AnyElement {
        if !self.host_reachability_enabled()
            || self.reachability_scope().is_none()
            || !direct_network_host(host)
        {
            return icon;
        }
        let heartbeat = match checked_target(host.destination.host()) {
            Some(target) => Heartbeat::from_sample(
                self.host_reachability.samples.get(&target),
                Instant::now(),
                self.host_reachability_interval(),
            ),
            None => Heartbeat {
                state: Reachability::Unavailable,
                pulse: false,
            },
        };
        heartbeat_icon(host.id, heartbeat, icon).into_any_element()
    }
}

/// One soft double beat at the arrival of a real echo; there is no idle animation.
fn heartbeat_opacity(progress: f32) -> f32 {
    let beat = |center: f32, width: f32| {
        let distance = ((progress - center) / width).abs().min(1.0);
        (1.0 - distance * distance).powi(2)
    };
    0.46 + 0.44 * beat(0.20, 0.20) + 0.23 * beat(0.49, 0.16)
}

fn heartbeat_icon(id: i64, heartbeat: Heartbeat, icon: AnyElement) -> gpui::Stateful<Div> {
    let tooltip: SharedString = heartbeat.state.text().into();
    let color = match heartbeat.state {
        Reachability::Unchecked => gpui::Hsla::from(text_tertiary()).opacity(0.40),
        Reachability::Reply => gpui::Hsla::from(success()).opacity(0.46),
        Reachability::NoReply => gpui::Hsla::from(warning()).opacity(0.60),
        Reachability::Unavailable => gpui::Hsla::from(text_secondary()).opacity(0.32),
    };
    let outline = div()
        .absolute()
        .inset_0()
        .rounded_md()
        .border_1()
        .border_color(color);
    let mut wrapper = div()
        .id(("icmp-host-icon", id as u64))
        .relative()
        .flex_shrink_0()
        .tooltip(move |_, cx| cx.new(|_| AppTooltip(tooltip.clone())).into())
        .child(icon);
    if heartbeat.pulse {
        let color = gpui::Hsla::from(success());
        wrapper = wrapper.child(outline.with_animation(
            "icmp-echo-heartbeat",
            Animation::new(HEARTBEAT_DURATION),
            move |outline, progress| {
                outline.border_color(color.opacity(heartbeat_opacity(progress)))
            },
        ));
    } else {
        wrapper = wrapper.child(outline);
    }
    wrapper
}

/// Labeled illustration only; neither the icons nor their preview pulse start a check.
pub(crate) fn host_reachability_preview() -> Div {
    use crate::ui::icon::{Icon, IconName};

    let preview = |id, state, label| {
        let icon = div()
            .w(px(26.0))
            .h(px(26.0))
            .flex()
            .items_center()
            .justify_center()
            .child(Icon::new(IconName::Hosts).size(18.0))
            .into_any_element();
        div()
            .flex()
            .items_center()
            .gap_1p5()
            .child(heartbeat_icon(
                id,
                Heartbeat {
                    state,
                    pulse: state == Reachability::Reply,
                },
                icon,
            ))
            .child(label)
    };

    div()
        .flex()
        .flex_wrap()
        .gap_3()
        .text_xs()
        .text_color(text_secondary())
        .child(preview(-1, Reachability::Reply, "Echo reply"))
        .child(preview(-2, Reachability::NoReply, "No echo reply"))
        .child(preview(-3, Reachability::Unchecked, "Not checked"))
}

fn ping_arguments(platform: &str) -> &'static [&'static str] {
    match platform {
        "windows" => &["/n", "1", "/w", "1500"],
        "macos" => &["-n", "-c", "1"],
        "linux" => &["-n", "-c", "1", "-W", "2"],
        _ => &[],
    }
}

fn ping_program(target: &str) -> Option<std::path::PathBuf> {
    use std::path::{Path, PathBuf};
    match std::env::consts::OS {
        "linux" => ["/usr/bin/ping", "/bin/ping"]
            .into_iter()
            .map(Path::new)
            .find(|path| path.is_file())
            .map(Path::to_owned),
        "macos" => Some(PathBuf::from(if target.contains(':') {
            "/sbin/ping6"
        } else {
            "/sbin/ping"
        })),
        "windows" => std::env::var_os("SystemRoot")
            .map(|root| PathBuf::from(root).join("System32").join("PING.EXE")),
        _ => None,
    }
}

fn classify_exit(platform: &str, status: ExitStatus, stdout: &[u8]) -> Reachability {
    if status.success() {
        // Windows reports certain ICMP errors as process success. Require a reply
        // line carrying a measured time; never accept an unreachable message.
        if platform == "windows" && !windows_echo_received(stdout) {
            Reachability::NoReply
        } else {
            Reachability::Reply
        }
    } else if (platform == "linux" && status.code() == Some(1))
        || (platform == "macos" && status.code() == Some(2))
        || platform == "windows" && status.code() == Some(1)
    {
        Reachability::NoReply
    } else {
        Reachability::Unavailable
    }
}

fn windows_echo_received(stdout: &[u8]) -> bool {
    let stdout = String::from_utf8_lossy(stdout);
    // A per-packet line ends with a latency field (IPv6) or a latency and TTL
    // (IPv4). Ignore aggregate lines beginning with whitespace and require a
    // numeric peer before the final reply separator.
    stdout.lines().any(|line| {
        if line.starts_with(char::is_whitespace) {
            return false;
        }
        let Some((prefix, metrics)) = line.rsplit_once(": ") else {
            return false;
        };
        let peer = prefix.split_whitespace().last();
        let is_ip = peer.is_some_and(|word| {
            word.split('%')
                .next()
                .is_some_and(|address| address.parse::<IpAddr>().is_ok())
        });
        is_ip
            && metrics.split_whitespace().any(|word| {
                word.strip_suffix("ms").is_some_and(|value| {
                    value.rsplit(['=', '<']).next().is_some_and(|value| {
                        !value.is_empty() && value.bytes().all(|b| b.is_ascii_digit())
                    })
                })
            })
    })
}

async fn ping(
    target: &str,
    cancelled: &AtomicBool,
    executor: &gpui::BackgroundExecutor,
) -> Option<Reachability> {
    if cancelled.load(Ordering::Acquire) {
        return None;
    }
    let Some(program) = ping_program(target) else {
        tracing::debug!("System ICMP helper unavailable");
        return Some(Reachability::Unavailable);
    };
    let os = std::env::consts::OS;
    let mut command = shellumi_core::process::background_command(program);
    command.args(ping_arguments(os)).arg(target);
    run_ping_command(command, os, cancelled, executor, PROCESS_TIMEOUT).await
}

async fn run_ping_command(
    mut command: std::process::Command,
    os: &str,
    cancelled: &AtomicBool,
    executor: &gpui::BackgroundExecutor,
    timeout: Duration,
) -> Option<Reachability> {
    if cancelled.load(Ordering::Acquire) {
        return None;
    }
    let mut child = match command
        .stdin(Stdio::null())
        .stdout(if os == "windows" {
            Stdio::piped()
        } else {
            Stdio::null()
        })
        .stderr(Stdio::null())
        .spawn()
    {
        Ok(child) => PingChild {
            process: child,
            reaped: false,
        },
        Err(error) => {
            tracing::debug!(kind = ?error.kind(), "Could not start system ICMP helper");
            return Some(Reachability::Unavailable);
        }
    };

    let deadline = Instant::now() + timeout;
    loop {
        if cancelled.load(Ordering::Acquire) {
            return None;
        }
        match child.process.try_wait() {
            Ok(Some(status)) => {
                child.reaped = true;
                use std::io::Read;
                let mut stdout = Vec::new();
                if let Some(output) = child.process.stdout.take() {
                    if let Err(error) = output.take(4096).read_to_end(&mut stdout) {
                        tracing::debug!(kind = ?error.kind(), "Could not read system ICMP result");
                        return Some(Reachability::Unavailable);
                    }
                }
                return Some(classify_exit(os, status, &stdout));
            }
            Ok(None) if Instant::now() < deadline => {
                executor.timer(Duration::from_millis(40)).await;
            }
            Ok(None) => {
                tracing::debug!("System ICMP check exceeded process deadline");
                return Some(Reachability::Unavailable);
            }
            Err(error) => {
                tracing::debug!(kind = ?error.kind(), "Could not wait for system ICMP helper");
                return Some(Reachability::Unavailable);
            }
        }
    }
}

// A background task may be dropped during shutdown before seeing cancellation.
struct PingChild {
    process: std::process::Child,
    reaped: bool,
}

impl Drop for PingChild {
    fn drop(&mut self) {
        if !self.reaped {
            terminate_helper(&mut self.process);
        }
    }
}

fn terminate_helper(child: &mut std::process::Child) {
    if let Err(error) = child.kill() {
        if matches!(child.try_wait(), Ok(Some(_))) {
            return;
        }
        tracing::warn!(kind = ?error.kind(), "Could not terminate system ICMP helper");
        return;
    }
    if let Err(error) = child.wait() {
        tracing::warn!(kind = ?error.kind(), "Could not reap system ICMP helper");
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn heartbeat_only_pulses_for_a_recent_reply_and_stale_samples_go_neutral() {
        let checked = Instant::now();
        let interval = MIN_INTERVAL;
        let reply = Sample {
            state: Reachability::Reply,
            checked,
        };
        let no_reply = Sample {
            state: Reachability::NoReply,
            checked,
        };
        assert_eq!(
            Heartbeat::from_sample(Some(&reply), checked, interval),
            Heartbeat {
                state: Reachability::Reply,
                pulse: true
            },
        );
        assert_eq!(
            Heartbeat::from_sample(Some(&reply), checked + HEARTBEAT_DURATION, interval),
            Heartbeat {
                state: Reachability::Reply,
                pulse: false
            },
        );
        assert_eq!(
            Heartbeat::from_sample(Some(&no_reply), checked, interval),
            Heartbeat {
                state: Reachability::NoReply,
                pulse: false
            },
        );
        assert_eq!(
            Heartbeat::from_sample(Some(&reply), checked + interval * 3, interval),
            Heartbeat {
                state: Reachability::Unchecked,
                pulse: false
            },
        );
        assert!((heartbeat_opacity(0.0) - heartbeat_opacity(1.0)).abs() < f32::EPSILON);
        assert!(heartbeat_opacity(0.20) > heartbeat_opacity(0.49));
        assert!(heartbeat_opacity(0.49) > heartbeat_opacity(0.80));
    }

    #[test]
    fn accepts_only_single_safe_non_multicast_destinations() {
        for (raw, expected) in [
            ("10.8.0.5", "10.8.0.5"),
            ("[2001:db8::5]", "2001:db8::5"),
            ("Node-01.Example.", "node-01.example."),
            ("xn--bcher-kva", "xn--bcher-kva"),
        ] {
            assert_eq!(checked_target(raw).as_deref(), Some(expected));
        }
        for raw in [
            "--help",
            "/t",
            "-e",
            "host.example next.example",
            "10.8.0.0/24",
            "bad;command",
            "node\n",
            "2001:db8::1%en0",
            "255.255.255.255",
            "224.0.0.1",
            "::ffff:224.0.0.1",
            "::",
            "ff02::1",
            "fe80::1",
            "host.example:22",
        ] {
            assert_eq!(checked_target(raw), None, "{raw}");
        }
    }

    #[test]
    fn process_arguments_always_request_one_echo() {
        assert_eq!(ping_arguments("linux"), ["-n", "-c", "1", "-W", "2"]);
        assert_eq!(ping_arguments("macos"), ["-n", "-c", "1"]);
        assert_eq!(ping_arguments("windows"), ["/n", "1", "/w", "1500"]);
        assert!(ping_arguments("other").is_empty());
    }

    #[test]
    fn windows_requires_timed_packet_reply_not_only_success_exit() {
        assert!(windows_echo_received(
            b"Reply from 10.10.10.5: bytes=32 time<1ms TTL=128\r\n"
        ));
        assert!(windows_echo_received(
            b"Respuesta desde 2001:db8::1: tiempo=8ms\r\n"
        ));
        assert!(!windows_echo_received(
            b"Reply from 10.10.10.1: Destination host unreachable.\r\n"
        ));
        assert!(!windows_echo_received(
            b"    Minimum = 0ms, Maximum = 0ms, Average = 0ms\r\n"
        ));
    }

    #[test]
    fn schedules_bounded_fair_deduplicated_checks() {
        let now = Instant::now();
        let mut monitor = HostReachability::default();
        monitor.replace_targets((1..=8).map(|i| format!("host{i}")).collect());
        let first = monitor.due(now, MIN_INTERVAL);
        assert_eq!(first, ["host1", "host2", "host3", "host4"]);
        assert!(monitor.due(now, MIN_INTERVAL).is_empty());
        for target in first {
            monitor.pending.remove(&target);
            monitor.samples.insert(
                target,
                Sample {
                    state: Reachability::Reply,
                    checked: now,
                },
            );
        }
        assert_eq!(
            monitor.due(now, MIN_INTERVAL),
            ["host5", "host6", "host7", "host8"]
        );
    }

    #[test]
    fn direct_inventory_targets_exclude_local_serial_and_jump_hosts() {
        let mut host = SavedHost {
            id: 1,
            name: "Loopback fixture".into(),
            destination: shellumi_core::SshDestination::new("127.0.0.1", "tester", 22).unwrap(),
            group_name: None,
            tags: vec![],
            jump_host: None,
            startup_snippet_id: None,
            protocol: "ssh".into(),
            protocol_config: None,
            identity_id: None,
            auth_dependency_unresolved: false,
            unresolved_identity_name: None,
        };
        assert_eq!(target_for_host(&host).as_deref(), Some("127.0.0.1"));
        host.jump_host = Some("fixture.invalid".into());
        assert_eq!(target_for_host(&host), None);
        host.jump_host = None;
        for protocol in ["local", "serial"] {
            host.protocol = protocol.into();
            assert_eq!(target_for_host(&host), None);
        }
    }

    #[test]
    fn empty_inventory_cancels_pending_work_and_allows_fresh_checks() {
        let now = Instant::now();
        let scope = Scope {
            vault: "first-vault".into(),
            load_generation: 1,
            interval: MIN_INTERVAL,
        };
        let cancelled = Arc::new(AtomicBool::new(false));
        let mut monitor = HostReachability {
            scope: Some(scope),
            cancelled: Some(cancelled.clone()),
            targets: Vec::new(),
            samples: HashMap::new(),
            pending: HashSet::new(),
            cursor: 0,
        };
        monitor.replace_targets(vec!["removed-host".into()]);
        assert_eq!(monitor.due(now, MIN_INTERVAL), ["removed-host"]);

        monitor.replace_targets(vec![]);
        assert!(cancelled.load(Ordering::Acquire));
        assert!(monitor.scope.is_none());
        assert!(monitor.pending.is_empty());
        assert!(monitor.samples.is_empty());
        assert!(monitor.due(now, MIN_INTERVAL).is_empty());

        monitor.replace_targets(vec!["new-host".into()]);
        assert_eq!(monitor.due(now, MIN_INTERVAL), ["new-host"]);
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn process_runner_reports_results_and_times_out_without_blocking_indefinitely() {
        let app = gpui::Application::headless();
        let executor = app.background_executor();
        let cancellation = AtomicBool::new(false);
        for (program, expected) in [
            ("/bin/true", Reachability::Reply),
            ("/bin/false", Reachability::NoReply),
            ("/__shellumi_missing_test_ping__", Reachability::Unavailable),
        ] {
            let command = shellumi_core::process::background_command(program);
            assert_eq!(
                executor.block(run_ping_command(
                    command,
                    "linux",
                    &cancellation,
                    &executor,
                    PROCESS_TIMEOUT,
                )),
                Some(expected),
            );
        }

        let mut sleeping = shellumi_core::process::background_command("/bin/sleep");
        sleeping.arg("10");
        let began = Instant::now();
        assert_eq!(
            executor.block(run_ping_command(
                sleeping,
                "linux",
                &cancellation,
                &executor,
                Duration::from_millis(100),
            )),
            Some(Reachability::Unavailable),
        );
        assert!(began.elapsed() < Duration::from_secs(5));

        std::thread::scope(|threads| {
            threads.spawn(|| {
                std::thread::sleep(Duration::from_millis(100));
                cancellation.store(true, Ordering::Release);
            });
            let mut sleeping = shellumi_core::process::background_command("/bin/sleep");
            sleeping.arg("10");
            let began = Instant::now();
            assert_eq!(
                executor.block(run_ping_command(
                    sleeping,
                    "linux",
                    &cancellation,
                    &executor,
                    PROCESS_TIMEOUT,
                )),
                None,
            );
            assert!(began.elapsed() < Duration::from_secs(2));
        });

        // If cancellation is already set it must not try to launch the helper.
        assert_eq!(
            executor.block(run_ping_command(
                shellumi_core::process::background_command("/bin/true"),
                "linux",
                &cancellation,
                &executor,
                PROCESS_TIMEOUT,
            )),
            None,
        );
    }

    #[cfg(target_os = "linux")]
    #[test]
    #[ignore = "needs a system ping helper and kernel permission for ICMP echo"]
    fn native_ping_loopback() {
        let app = gpui::Application::headless();
        let executor = app.background_executor();
        let target = "127.0.0.1";
        let program = std::env::var_os("SHELLUMI_TEST_PING_PATH")
            .map(std::path::PathBuf::from)
            .or_else(|| ping_program(target))
            .expect("install iputils-ping or set SHELLUMI_TEST_PING_PATH to its absolute path");
        assert!(program.is_absolute());
        let mut command = shellumi_core::process::background_command(program);
        command.args(ping_arguments("linux")).arg(target);
        assert_eq!(
            executor.block(run_ping_command(
                command,
                "linux",
                &AtomicBool::new(false),
                &executor,
                PROCESS_TIMEOUT,
            )),
            Some(Reachability::Reply),
            "a live ICMP echo to loopback requires kernel permission",
        );
    }
}
