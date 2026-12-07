//! Optional, local ICMP checks for the active saved Hosts inventory.

use std::collections::{BTreeSet, HashMap, HashSet};
use std::net::IpAddr;
use std::process::{ExitStatus, Stdio};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

use gpui::{
    canvas, div, prelude::*, px, quad, transparent_black, AnyElement, BorderStyle, Context, Div,
    Hsla, SharedString,
};
use shellumi_ui::components::button::AppTooltip;
use shellumi_ui::theme::{success, text_secondary, text_tertiary, warning};

use crate::{ConnectionProtocol, HostState, SavedHost, Shellumi};

const MAX_IN_FLIGHT: usize = 4;
const SCHEDULER_TICK: Duration = Duration::from_millis(250);
const PROCESS_TIMEOUT: Duration = Duration::from_secs(3);
const MIN_INTERVAL: Duration = Duration::from_secs(15);
const MAX_INTERVAL: Duration = Duration::from_secs(600);
#[cfg(feature = "monitoring-acceptance")]
pub(crate) mod acceptance;

const HEARTBEAT_PERIOD: Duration = Duration::from_millis(3_600);
const FIRST_BEAT_MS: u128 = 570;
const SECOND_BEAT_START_MS: u128 = 670;
const SECOND_BEAT_MS: u128 = 530;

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
            Self::Unchecked => "ICMP: No recent result",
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

fn displayed_reachability(
    sample: Option<&Sample>,
    now: Instant,
    interval: Duration,
) -> Reachability {
    sample
        .filter(|sample| {
            now.saturating_duration_since(sample.checked) <= interval.saturating_mul(2)
        })
        .map_or(Reachability::Unchecked, |sample| sample.state)
}

#[derive(Default)]
pub(crate) struct HostReachability {
    scope: Option<Scope>,
    cancelled: Option<Arc<AtomicBool>>,
    targets: Vec<String>,
    samples: HashMap<String, Sample>,
    pending: HashSet<String>,
    cursor: usize,
    heartbeat_started: Option<Instant>,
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
        self.heartbeat_started = None;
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

    // The existing inventory tick starts a shared, short burst. No continuous
    // animation or ICMP timing changes are needed in between heartbeat bursts.
    fn advance_heartbeat(&mut self, now: Instant, interval: Duration) -> bool {
        if self
            .heartbeat_started
            .is_some_and(|started| now.saturating_duration_since(started) < HEARTBEAT_PERIOD)
        {
            return false;
        }
        if !self.samples.values().any(|sample| {
            displayed_reachability(Some(sample), now, interval) == Reachability::Reply
        }) {
            return self.heartbeat_started.take().is_some();
        }
        self.heartbeat_started = Some(now);
        true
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
                let now = Instant::now();
                if app.host_reachability.advance_heartbeat(now, scope.interval) {
                    cx.notify();
                }
                for target in app.host_reachability.due(now, scope.interval) {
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
                        let now = Instant::now();
                        monitor.samples.insert(
                            target,
                            Sample {
                                state,
                                checked: now,
                            },
                        );
                        if state == Reachability::Reply && monitor.heartbeat_started.is_none() {
                            monitor.heartbeat_started = Some(now);
                        }
                        cx.notify();
                    }
                }
            });
        })
        .detach();
    }

    /// Frame the rendered OS/logo image itself, not the containing row or tile.
    pub(crate) fn inventory_reachability_icon(
        &self,
        host: &SavedHost,
        icon: AnyElement,
        image_size: f32,
    ) -> AnyElement {
        if !self.host_reachability_enabled()
            || self.reachability_scope().is_none()
            || !direct_network_host(host)
        {
            return icon;
        }
        let state = match checked_target(host.destination.host()) {
            Some(target) => displayed_reachability(
                self.host_reachability.samples.get(&target),
                Instant::now(),
                self.host_reachability_interval(),
            ),
            None => Reachability::Unavailable,
        };
        let pulse = if self.desktop.preferences.animations_enabled {
            self.host_reachability
                .heartbeat_started
                .map_or(Pulse::Still, Pulse::Inventory)
        } else {
            Pulse::Still
        };
        heartbeat_icon(host.id, state, pulse, image_size, icon).into_any_element()
    }
}

#[derive(Clone, Copy)]
enum Pulse {
    Still,
    Inventory(Instant),
    Preview,
    #[cfg(feature = "monitoring-acceptance")]
    Fixture(u128),
}

impl Pulse {
    fn age_ms(self) -> Option<u128> {
        match self {
            Self::Still => None,
            #[cfg(feature = "monitoring-acceptance")]
            Self::Fixture(age) => Some(age),
            Self::Inventory(started) => Some(started.elapsed().as_millis()),
            Self::Preview => {
                static START: std::sync::OnceLock<Instant> = std::sync::OnceLock::new();
                Some(
                    START.get_or_init(Instant::now).elapsed().as_millis()
                        % HEARTBEAT_PERIOD.as_millis(),
                )
            }
        }
    }
}

/// Two expanding strokes. The first is brighter/larger, like a heartbeat.
fn heartbeat_wave(age: u128) -> Option<(f32, f32)> {
    let (elapsed, length, breadth, alpha) = if age < FIRST_BEAT_MS {
        (age, FIRST_BEAT_MS, 5.0, 0.94)
    } else if (SECOND_BEAT_START_MS..SECOND_BEAT_START_MS + SECOND_BEAT_MS).contains(&age) {
        (age - SECOND_BEAT_START_MS, SECOND_BEAT_MS, 3.7, 0.75)
    } else {
        return None;
    };
    let progress = elapsed as f32 / length as f32;
    Some((1.0 + breadth * progress, alpha * (1.0 - progress).powi(2)))
}

fn frame_edge(image_size: f32) -> f32 {
    image_size + 3.0
}

fn heartbeat_icon(
    id: i64,
    state: Reachability,
    pulse: Pulse,
    image_size: f32,
    icon: AnyElement,
) -> gpui::Stateful<Div> {
    let tooltip: SharedString = state.text().into();
    let color = match state {
        Reachability::Unchecked => Hsla::from(text_tertiary()).opacity(0.38),
        Reachability::Reply => Hsla::from(success()).opacity(0.94),
        Reachability::NoReply => Hsla::from(warning()).opacity(0.86),
        Reachability::Unavailable => Hsla::from(text_secondary()).opacity(0.34),
    };
    let frame = canvas(
        |_, _, _| (),
        move |bounds, (), window, _| {
            window.paint_quad(quad(
                bounds,
                px(6.0),
                transparent_black(),
                px(1.5),
                color,
                BorderStyle::Solid,
            ));
            let active = window.is_window_active();
            #[cfg(feature = "monitoring-acceptance")]
            let active = active || matches!(pulse, Pulse::Fixture(_));
            let age = (state == Reachability::Reply
                && active
                && bounds.intersects(&window.content_mask().bounds))
            .then(|| pulse.age_ms())
            .flatten();
            let halo = age.and_then(heartbeat_wave).map(|(outset, alpha)| {
                let halo_bounds = bounds.inset(-px(outset));
                window.paint_quad(quad(
                    halo_bounds,
                    px(6.0 + outset),
                    transparent_black(),
                    px(2.0),
                    Hsla::from(success()).opacity(alpha),
                    BorderStyle::Solid,
                ));
                halo_bounds
            });
            #[cfg(feature = "monitoring-acceptance")]
            if matches!(pulse, Pulse::Fixture(_)) {
                acceptance::record_stroke(acceptance::Stroke {
                    base: bounds,
                    color,
                    halo,
                });
            }
            // The result is also returned to the opt-in native paint probe.
            let _ = halo;
            let animate = matches!(pulse, Pulse::Inventory(_) | Pulse::Preview);
            if animate
                && age.is_some_and(|age| {
                    age < SECOND_BEAT_START_MS + SECOND_BEAT_MS || matches!(pulse, Pulse::Preview)
                })
            {
                window.request_animation_frame();
            }
        },
    )
    .absolute()
    .inset_0();
    div()
        .id(("icmp-host-logo", id as u64))
        .size(px(frame_edge(image_size)))
        .relative()
        .flex()
        .flex_shrink_0()
        .items_center()
        .justify_center()
        .tooltip(move |_, cx| cx.new(|_| AppTooltip(tooltip.clone())).into())
        .child(icon)
        .child(frame)
}

/// Labeled illustration with the same border and heartbeat as Hosts. Never polls.
pub(crate) fn host_reachability_preview(animations_enabled: bool) -> Div {
    let preview = |id, state, logo, label| {
        let image_size = 24.0;
        div()
            .flex()
            .items_center()
            .gap_2()
            .child(heartbeat_icon(
                id,
                state,
                if animations_enabled {
                    Pulse::Preview
                } else {
                    Pulse::Still
                },
                image_size,
                crate::ui::icon::render_icon(logo, false, image_size),
            ))
            .child(label)
    };
    div()
        .flex()
        .flex_wrap()
        .gap_4()
        .text_xs()
        .text_color(text_secondary())
        .child(preview(-1, Reachability::Reply, "os_macos", "Echo reply"))
        .child(preview(
            -2,
            Reachability::NoReply,
            "os_linux",
            "No echo reply",
        ))
        .child(preview(
            -3,
            Reachability::Unchecked,
            "os_windows",
            "Not checked",
        ))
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
    fn heartbeat_repeats_for_a_fresh_reply_without_rechecking_the_host() {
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
        let mut monitor = HostReachability::default();
        monitor.samples.insert("fixture".into(), no_reply);
        assert!(!monitor.advance_heartbeat(checked, interval));
        monitor.samples.insert("fixture".into(), reply);
        assert!(monitor.advance_heartbeat(checked, interval));
        assert!(!monitor.advance_heartbeat(checked + HEARTBEAT_PERIOD / 2, interval));
        assert!(monitor.advance_heartbeat(checked + HEARTBEAT_PERIOD, interval));
        assert!(monitor.advance_heartbeat(checked + interval * 3, interval));
        assert_eq!(monitor.heartbeat_started, None);
        assert_eq!(
            displayed_reachability(Some(&reply), checked + interval * 3, interval),
            Reachability::Unchecked,
        );
    }

    #[test]
    fn logo_border_fits_both_image_sizes_and_pulse_expands_twice() {
        for image_size in [22.0, 30.0] {
            assert_eq!(frame_edge(image_size) - image_size, 3.0);
        }
        let (initial_size, initial_alpha) = heartbeat_wave(0).unwrap();
        let (expanded_size, fading_alpha) = heartbeat_wave(220).unwrap();
        assert!(expanded_size > initial_size + 1.5);
        assert!(initial_alpha > 0.9 && fading_alpha < initial_alpha);
        assert!(heartbeat_wave(FIRST_BEAT_MS).is_none());
        let (second_size, second_alpha) = heartbeat_wave(SECOND_BEAT_START_MS).unwrap();
        assert!(second_size < expanded_size && second_alpha > 0.7);
        assert!(heartbeat_wave(SECOND_BEAT_START_MS + SECOND_BEAT_MS).is_none());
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
            heartbeat_started: None,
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
