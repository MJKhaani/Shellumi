//! Capture a read-only CDP report from one explicitly selected, trusted SSH device.
use shellumi_core::connection::{
    append_legacy_ssh_options, supported_legacy_ssh_options, ConnectionPlan,
};
use shellumi_core::infrastructure::cdp::{parse_detailed_switches, CdpSwitch};
use shellumi_core::{AuthMethod, Identity, SshDestination};
use std::io::{Read, Write};
use std::net::IpAddr;
use std::process::Stdio;
use std::sync::mpsc::{self, TryRecvError};
use std::time::{Duration, Instant};

const CDP_COMMAND: &str = "show cdp neighbors detail";
const CDP_CAPTURE_LIMIT: usize = 1024 * 1024;
const CDP_DEADLINE: Duration = Duration::from_secs(20);
const CDP_STDERR_LIMIT: usize = 16 * 1024;
// These are session-only CLI commands; nothing from the target or form is
// interpolated. Disabling the pager does not change the running configuration.
const CDP_CLI_INPUT: &[u8] = b"terminal length 0\nshow cdp neighbors detail\nexit\n";

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum CaptureMode {
    Exec,
    CiscoCli,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum SshFailure {
    ChangedHostKey,
    UnknownHostKey,
    Authentication,
    Algorithms,
    Connection,
    ExecUnavailable,
    CliUnavailable,
    Other,
}

impl SshFailure {
    fn classify(stderr: &[u8]) -> Self {
        let message = String::from_utf8_lossy(stderr).to_ascii_lowercase();
        if message.contains("remote host identification has changed")
            || message.contains("offending ")
            || message.contains("possible dns spoofing")
        {
            Self::ChangedHostKey
        } else if message.contains("host key verification failed")
            || message.contains("you have requested strict checking")
        {
            Self::UnknownHostKey
        } else if message.contains("permission denied")
            || message.contains("too many authentication failures")
            || message.contains("credential helper:")
        {
            Self::Authentication
        } else if message.contains("no matching ") || message.contains("unable to negotiate") {
            Self::Algorithms
        } else if message.contains("connection timed out")
            || message.contains("connection refused")
            || message.contains("connection reset")
            || message.contains("could not resolve hostname")
            || message.contains("network is unreachable")
        {
            Self::Connection
        } else if message.lines().any(|line| {
            line.trim()
                .strip_prefix("exec request failed on channel ")
                .is_some_and(|suffix| {
                    !suffix.is_empty() && suffix.bytes().all(|byte| byte.is_ascii_digit())
                })
        }) {
            Self::ExecUnavailable
        } else if message.contains("shell request failed")
            || message.contains("pty allocation request failed")
            || message.contains("open failed: resource shortage")
            || message.contains("administratively prohibited")
        {
            Self::CliUnavailable
        } else {
            Self::Other
        }
    }

    fn guidance(self) -> &'static str {
        match self {
            Self::ChangedHostKey => "The switch SSH host key changed. Verify the new fingerprint independently before updating your trusted key.",
            Self::UnknownHostKey => "The switch SSH host key is not trusted. Connect normally to this same IP and verify its fingerprint before retrying.",
            Self::Authentication => "SSH authentication failed. Check the selected identity. CDP does not answer keyboard-interactive or MFA prompts.",
            Self::Algorithms => "OpenSSH and the switch could not agree on algorithms. For a trusted legacy switch, check Settings → Connections → Legacy SSH algorithms.",
            Self::Connection => "OpenSSH could not reach the switch. Check the management IP and SSH port 22.",
            Self::ExecUnavailable | Self::CliUnavailable => "The switch refused the SSH command or CLI session. Check that the selected account can open a Cisco CLI and run show cdp neighbors detail.",
            Self::Other => "OpenSSH exited before completing CDP. Try the same IP and identity in a normal SSH session; check that it can run show cdp neighbors detail.",
        }
    }
}

#[derive(Debug)]
enum CaptureError {
    Local(&'static str),
    Ssh {
        kind: SshFailure,
        exit_code: Option<i32>,
    },
}

impl From<&'static str> for CaptureError {
    fn from(reason: &'static str) -> Self {
        Self::Local(reason)
    }
}

fn is_direct_host(host: &str) -> bool {
    if host.parse::<std::net::IpAddr>().is_ok() {
        return true;
    }
    let hostname = host.strip_suffix('.').unwrap_or(host);
    hostname.len() <= 253
        && hostname.split('.').all(|label| {
            !label.is_empty()
                && label.len() <= 63
                && !label.starts_with('-')
                && !label.ends_with('-')
                && label
                    .bytes()
                    .all(|c| c.is_ascii_alphanumeric() || c == b'-')
        })
}

fn capture_arguments(
    plan: &ConnectionPlan,
    legacy_options: &[(String, String)],
    mode: CaptureMode,
) -> Vec<String> {
    let mut args = vec!["-F".to_owned(), "none".into(), "-e".into(), "none".into()];
    args.push(
        if mode == CaptureMode::Exec {
            "-T"
        } else {
            "-tt"
        }
        .into(),
    );
    for option in [
        "StrictHostKeyChecking=yes",
        "UpdateHostKeys=no",
        "ControlMaster=no",
        "ControlPath=none",
        "ClearAllForwardings=yes",
        "ForwardAgent=no",
        "ForwardX11=no",
        "IdentityAgent=none",
        "ConnectionAttempts=1",
        "ConnectTimeout=8",
        "NumberOfPasswordPrompts=1",
        "KbdInteractiveAuthentication=no",
        "GSSAPIAuthentication=no",
        "HostbasedAuthentication=no",
        "PermitLocalCommand=no",
        "ProxyCommand=none",
        "ProxyJump=none",
        if plan.uses_askpass() {
            "BatchMode=no"
        } else {
            "BatchMode=yes"
        },
    ] {
        args.extend(["-o".to_owned(), option.into()]);
    }
    // Pin policy even if a future launcher reorders duplicate OpenSSH options.
    let mut launch = plan.ssh_arguments.clone();
    for argument in &mut launch {
        if argument == "StrictHostKeyChecking=ask" {
            *argument = "StrictHostKeyChecking=yes".into();
        }
    }
    args.extend(launch);
    append_legacy_ssh_options(&mut args, legacy_options);
    if mode == CaptureMode::Exec {
        args.push(CDP_COMMAND.into());
    }
    args
}

fn read_pipe(
    mut stream: impl Read + Send + 'static,
    limit: usize,
    name: &str,
) -> std::io::Result<mpsc::Receiver<std::io::Result<Vec<u8>>>> {
    let (send, receive) = mpsc::sync_channel(1);
    std::thread::Builder::new()
        .name(name.into())
        .spawn(move || {
            let mut bytes = Vec::new();
            let result = (&mut stream)
                .take(limit as u64 + 1)
                .read_to_end(&mut bytes)
                .map(|_| bytes);
            // A timeout can drop the receiving end before this reader finishes.
            if send.send(result).is_err() {
                tracing::debug!("CDP capture reader was cancelled");
            }
        })?;
    Ok(receive)
}

fn poll_pipe(
    receive: &mpsc::Receiver<std::io::Result<Vec<u8>>>,
    limit: usize,
) -> Result<Option<Vec<u8>>, CaptureError> {
    match receive.try_recv() {
        Ok(Ok(bytes)) if bytes.len() <= limit => Ok(Some(bytes)),
        Ok(Ok(_)) => Err("SSH output exceeded the CDP capture limit".into()),
        Ok(Err(_)) | Err(TryRecvError::Disconnected) => {
            Err("Could not read SSH output for CDP".into())
        }
        Err(TryRecvError::Empty) => Ok(None),
    }
}

fn read_cdp_report(
    plan: &ConnectionPlan,
    legacy_options: &[(String, String)],
    mode: CaptureMode,
) -> Result<String, CaptureError> {
    let mut command = shellumi_core::process::background_command("ssh");
    command
        .args(capture_arguments(plan, legacy_options, mode))
        .stdin(if mode == CaptureMode::Exec {
            Stdio::null()
        } else {
            Stdio::piped()
        })
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    if mode == CaptureMode::CiscoCli {
        command.env("TERM", "dumb");
    }
    if !plan.uses_askpass() {
        command.env_remove("SSH_ASKPASS");
        command.env_remove("SSH_ASKPASS_REQUIRE");
    }
    let credentials = crate::askpass::process_credentials(plan)
        .map_err(|_| "SSH credential helper unavailable")?;
    command.envs(credentials.environment().iter().cloned());
    let mut child = command.spawn().map_err(|_| "Could not start OpenSSH")?;
    let result = (|| -> Result<String, CaptureError> {
        let stdout = read_pipe(
            child.stdout.take().ok_or("Could not open SSH output")?,
            CDP_CAPTURE_LIMIT,
            "discovery-cdp-output",
        )
        .map_err(|_| "Could not start CDP output reader")?;
        let stderr = read_pipe(
            child
                .stderr
                .take()
                .ok_or("Could not open SSH diagnostics")?,
            CDP_STDERR_LIMIT,
            "discovery-cdp-diagnostics",
        )
        .map_err(|_| "Could not start CDP diagnostic reader")?;
        if mode == CaptureMode::CiscoCli {
            // The short fixed script fits in the pipe even before SSH connects.
            // A closed input pipe does not override more useful SSH diagnostics.
            if let Some(mut input) = child.stdin.take() {
                if let Err(error) = input.write_all(CDP_CLI_INPUT) {
                    tracing::debug!(kind = ?error.kind(), "Could not write fixed Cisco CLI input");
                }
            }
        }

        let deadline = Instant::now() + CDP_DEADLINE;
        let mut output = None;
        let mut diagnostics = None;
        let mut status = None;
        while Instant::now() < deadline {
            if output.is_none() {
                output = poll_pipe(&stdout, CDP_CAPTURE_LIMIT)?;
            }
            if diagnostics.is_none() {
                diagnostics = poll_pipe(&stderr, CDP_STDERR_LIMIT)?;
            }
            if status.is_none() {
                status = child.try_wait().map_err(|_| "Could not wait for OpenSSH")?;
            }
            if let (Some(status), Some(stderr)) = (status, diagnostics.as_deref()) {
                if !status.success() {
                    return Err(CaptureError::Ssh {
                        kind: SshFailure::classify(stderr),
                        exit_code: status.code(),
                    });
                }
                if let Some(bytes) = output.take() {
                    return String::from_utf8(bytes).map_err(|_| "CDP output was not UTF-8".into());
                }
            }
            std::thread::sleep(Duration::from_millis(20));
        }
        Err("CDP command timed out. Check that the switch can display the complete report without paging.".into())
    })();
    if result.is_err() {
        if let Err(error) = child.kill() {
            tracing::debug!(kind = ?error.kind(), "CDP capture process did not require a signal or could not be signaled");
        }
        if let Err(error) = child.wait() {
            tracing::warn!(kind = ?error.kind(), "Could not reap CDP capture process");
        }
    }
    result
}

/// An in-memory first-use challenge for one explicitly selected CDP IP.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(super) struct CdpHostKeyReview {
    address: IpAddr,
    endpoint: String,
    fingerprint: String,
}

impl CdpHostKeyReview {
    #[cfg(test)]
    pub(super) fn fixture(address: IpAddr) -> Self {
        Self {
            address,
            endpoint: address.to_string(),
            fingerprint: "SHA256:fixture".into(),
        }
    }

    pub(super) fn address(&self) -> IpAddr {
        self.address
    }

    pub(super) fn fingerprint(&self) -> &str {
        &self.fingerprint
    }
}

fn challenge_matches_address(endpoint: &str, address: IpAddr) -> bool {
    let matches = |value: &str| value.parse::<IpAddr>().ok() == Some(address);
    matches(endpoint)
        || endpoint.split_once(" (").is_some_and(|(host, peer)| {
            matches(host) && peer.strip_suffix(')').is_some_and(matches)
        })
}

fn trust_plan(address: IpAddr, legacy: bool) -> Result<ConnectionPlan, String> {
    // SSH transport verifies the host before user authentication. This
    // fixed username and empty identity do not reveal any vault identity.
    let destination = SshDestination::new(&address.to_string(), "shellumi", 22)
        .map_err(|_| "Could not prepare the switch SSH host-key check.")?;
    let mut plan = ConnectionPlan::new(destination, None, None)
        .map_err(|_| "Could not prepare the switch SSH host-key check.")?;
    let legacy_options = if legacy {
        supported_legacy_ssh_options()
    } else {
        Vec::new()
    };
    // Derive the direct route and negotiation options from the same CDP
    // argv. The trust backend substitutes its credential-free flags and
    // retains the -F none and algorithm options. There is no remote command.
    let mut args = capture_arguments(&plan, &legacy_options, CaptureMode::Exec);
    args.pop();
    plan.ssh_arguments = args;
    Ok(plan)
}

fn unsuitable_host_key(trust: crate::ssh_trust::HostTrust) -> String {
    use crate::ssh_trust::HostTrust;
    match trust {
        HostTrust::Changed { .. } => SshFailure::ChangedHostKey.guidance().into(),
        HostTrust::LegacyRequired(_) => SshFailure::Algorithms.guidance().into(),
        _ => "The switch SSH host key could not be verified for this exact IP. Verify and enroll it using OpenSSH, then retry.".into(),
    }
}

/// Call off the UI thread after the user explicitly selects an IP to review.
pub(super) fn review_host_key(
    address: IpAddr,
    legacy: bool,
) -> Result<Option<CdpHostKeyReview>, String> {
    use crate::ssh_trust::HostTrust;
    tracing::debug!("Reviewing the SSH key for one selected CDP target without credentials");
    let plan = trust_plan(address, legacy)?;
    match crate::ssh_trust::check(&plan, None)? {
        HostTrust::Ready => Ok(None),
        HostTrust::Unknown {
            endpoint,
            fingerprint,
        } if challenge_matches_address(&endpoint, address) => Ok(Some(CdpHostKeyReview {
            address,
            endpoint,
            fingerprint,
        })),
        other => Err(unsuitable_host_key(other)),
    }
}

/// Call off the UI thread only after the user explicitly verifies and approves
/// this exact fingerprint. A separate read still uses strict SSH checking.
pub(super) fn trust_host_key(review: CdpHostKeyReview, legacy: bool) -> Result<(), String> {
    use crate::ssh_trust::HostTrust;
    let plan = trust_plan(review.address, legacy)?;
    let trust = crate::ssh_trust::check(&plan, Some((&review.endpoint, &review.fingerprint)))?;
    match trust {
        HostTrust::Ready => {
            tracing::info!("Stored an explicitly approved CDP SSH host key");
            Ok(())
        }
        other => Err(unsuitable_host_key(other)),
    }
}

/// Retain fingerprints, not copies of the user's known-hosts file.
pub(super) enum LayerTrust {
    Known,
    New(CdpHostKeyReview),
    Changed {
        presented: Option<String>,
        saved: Vec<String>,
        replaceable: bool,
    },
}

/// This probe cannot use login credentials.
pub(super) fn inspect_layer_key(address: IpAddr, legacy: bool) -> Result<LayerTrust, String> {
    use crate::ssh_trust::HostTrust;
    match crate::ssh_trust::check(&trust_plan(address, legacy)?, None)? {
        HostTrust::Ready => Ok(LayerTrust::Known),
        HostTrust::Unknown {
            endpoint,
            fingerprint,
        } if challenge_matches_address(&endpoint, address) => {
            Ok(LayerTrust::New(CdpHostKeyReview {
                address,
                endpoint,
                fingerprint,
            }))
        }
        HostTrust::Changed {
            presented,
            saved,
            replacement,
        } => Ok(LayerTrust::Changed {
            presented,
            saved,
            replaceable: replacement.is_some(),
        }),
        other => Err(unsuitable_host_key(other)),
    }
}

/// Apply only the decision shown to the user. Refresh a replacement candidate
/// after other rows have written the file, but require the same old and new
/// fingerprints. The trust backend revalidates the exact record before writing.
pub(super) fn approve_layer_key(
    address: IpAddr,
    legacy: bool,
    decision: LayerTrust,
) -> Result<(), String> {
    use crate::ssh_trust::HostTrust;
    match decision {
        LayerTrust::Known => match inspect_layer_key(address, legacy)? {
            LayerTrust::Known => Ok(()),
            _ => {
                Err("The trusted SSH key changed during review. No CDP login was attempted.".into())
            }
        },
        LayerTrust::New(review) if review.address() == address => trust_host_key(review, legacy),
        LayerTrust::Changed {
            presented: Some(presented),
            saved,
            replaceable: true,
        } => {
            let plan = trust_plan(address, legacy)?;
            let HostTrust::Changed {
                presented: Some(current),
                saved: current_saved,
                replacement: Some(candidate),
            } = crate::ssh_trust::check(&plan, None)?
            else {
                return Err("The changed SSH key is no longer eligible for replacement.".into());
            };
            if current != presented || current_saved != saved {
                return Err(
                    "The SSH fingerprints changed during review. Verify them again.".into(),
                );
            }
            crate::ssh_trust::replace_verified_key(&plan, &candidate)
        }
        _ => Err("This SSH host key cannot be approved here.".into()),
    }
}

pub(super) enum CdpRead {
    Inventory(Vec<CdpSwitch>),
    Review(CdpHostKeyReview),
}

/// Call only on a background worker after the user selects this specific target.
pub(super) async fn collect(
    destination: SshDestination,
    identity: Identity,
    vault_password: Option<shellumi_core::SecretString>,
    legacy: bool,
) -> Result<CdpRead, String> {
    if !is_direct_host(destination.host()) {
        tracing::debug!("Rejected an invalid direct CDP destination");
        return Err("Enter a direct switch IP address or hostname for CDP.".into());
    }
    if !matches!(
        identity.auth_method,
        AuthMethod::Password | AuthMethod::PublicKey { .. } | AuthMethod::Certificate { .. }
    ) {
        tracing::debug!("Rejected non-dedicated identity for CDP capture");
        return Err(
            "Choose a saved SSH password, local key, or certificate identity for CDP.".into(),
        );
    }
    let password_identity = matches!(identity.auth_method, AuthMethod::Password);
    let resolved = match vault_password {
        Some(password) => ConnectionPlan::new_vault_password(destination, None, password),
        None => ConnectionPlan::new(destination, Some(&identity), None),
    };
    let plan = resolved.map_err(|_| {
        tracing::debug!("Could not prepare saved identity for CDP capture");
        "The selected identity cannot be used to read CDP.".to_owned()
    })?;
    if password_identity && !plan.uses_askpass() {
        tracing::debug!("Rejected missing SSH password reference for CDP capture");
        return Err("The selected identity does not have a saved SSH password.".into());
    }
    tracing::debug!("Starting bounded CDP capture for one explicitly selected switch");
    let legacy_options = if legacy {
        supported_legacy_ssh_options()
    } else {
        Vec::new()
    };
    let first = read_cdp_report(&plan, &legacy_options, CaptureMode::Exec);
    let capture = if matches!(
        &first,
        Err(CaptureError::Ssh {
            kind: SshFailure::ExecUnavailable,
            ..
        })
    ) {
        tracing::debug!("Cisco switch refused SSH exec; retrying fixed command via CLI on the same trusted target");
        read_cdp_report(&plan, &legacy_options, CaptureMode::CiscoCli)
    } else {
        first
    };
    if matches!(
        &capture,
        Err(CaptureError::Ssh {
            kind: SshFailure::UnknownHostKey,
            ..
        })
    ) {
        if let Ok(address) = plan.destination.host().parse() {
            if let Some(review) = review_host_key(address, legacy)? {
                return Ok(CdpRead::Review(review));
            }
        }
    }
    let output = capture.map_err(|error| match error {
        CaptureError::Ssh { kind, exit_code } => {
            tracing::warn!(?kind, ?exit_code, "CDP capture stopped");
            kind.guidance().to_owned()
        }
        CaptureError::Local(reason) => {
            tracing::warn!(reason, "CDP capture stopped");
            reason.to_owned()
        }
    })?;
    parse_detailed_switches(&output)
        .map(CdpRead::Inventory)
        .map_err(|error| error.to_string())
}

#[cfg(test)]
mod tests {
    use super::{
        capture_arguments, challenge_matches_address, is_direct_host, trust_plan, CaptureMode,
        SshFailure, CDP_CLI_INPUT, CDP_COMMAND,
    };
    use shellumi_core::{connection::ConnectionPlan, SshDestination};

    #[test]
    fn cdp_first_use_binds_the_exact_ip_and_default_port() {
        let ipv4 = "192.0.2.10".parse().unwrap();
        assert!(challenge_matches_address("192.0.2.10 (192.0.2.10)", ipv4));
        assert!(challenge_matches_address("192.0.2.10", ipv4));
        for mismatched in [
            "192.0.2.10 (192.0.2.11)",
            "192.0.2.11 (192.0.2.10)",
            "[192.0.2.10]:2222 (192.0.2.10)",
            "arbitrary-host (192.0.2.10)",
        ] {
            assert!(!challenge_matches_address(mismatched, ipv4));
        }
        assert!(challenge_matches_address(
            "2001:db8::1 (2001:db8::1)",
            "2001:db8::1".parse().unwrap()
        ));
    }

    #[test]
    fn cdp_first_use_plan_is_credential_free_and_matches_the_capture_route() {
        let plan = trust_plan("192.0.2.10".parse().unwrap(), false).unwrap();
        assert!(!plan.uses_askpass());
        assert!(plan.identity_file.is_none() && plan.certificate_file.is_none());
        assert_eq!(&plan.ssh_arguments[..2], ["-F", "none"]);
        assert_eq!(plan.ssh_arguments.last().unwrap(), "192.0.2.10");
        assert!(plan.ssh_arguments.iter().any(|arg| arg == "ProxyJump=none"));
        assert!(!plan.ssh_arguments.iter().any(|arg| arg == CDP_COMMAND));
    }

    #[test]
    fn cdp_target_excludes_user_info_urls_and_ssh_options() {
        for target in ["switch-01.example", "192.0.2.1", "2001:db8::1"] {
            assert!(is_direct_host(target));
        }
        for target in [
            "",
            "-Q",
            "user@host",
            "ssh://example",
            "example:2222",
            "example%2E",
            "host;echo",
        ] {
            assert!(!is_direct_host(target));
        }
    }

    #[test]
    fn cdp_capture_uses_only_a_fixed_remote_command_and_strict_ssh() {
        let destination = SshDestination::new("192.0.2.1", "demo", 22).unwrap();
        let plan = ConnectionPlan::new(destination, None, None).unwrap();
        let options = &[("HostKeyAlgorithms".into(), "+ssh-rsa".into())];
        let args = capture_arguments(&plan, options, CaptureMode::Exec);
        assert_eq!(&args[..5], ["-F", "none", "-e", "none", "-T"]);
        let strict = args
            .iter()
            .find(|arg| arg.starts_with("StrictHostKeyChecking="));
        assert_eq!(
            strict.map(String::as_str),
            Some("StrictHostKeyChecking=yes")
        );
        assert!(args.iter().any(|arg| arg == "ControlPath=none"));
        assert!(args.iter().any(|arg| arg == "ProxyJump=none"));
        assert!(args.iter().any(|arg| arg == "ForwardAgent=no"));
        assert!(args.iter().any(|arg| arg == "IdentityAgent=none"));
        assert!(args.iter().any(|arg| arg == "HostKeyAlgorithms=+ssh-rsa"));
        let target = args.iter().position(|arg| arg == "--").unwrap();
        assert_eq!(&args[target..], ["--", "192.0.2.1", CDP_COMMAND]);
    }

    #[test]
    fn cisco_cli_uses_fixed_input_and_the_same_strict_destination() {
        let destination = SshDestination::new("192.0.2.1", "demo", 22).unwrap();
        let plan = ConnectionPlan::new(destination, None, None).unwrap();
        let args = capture_arguments(&plan, &[], CaptureMode::CiscoCli);
        assert!(args.iter().any(|arg| arg == "-tt"));
        assert!(args.iter().any(|arg| arg == "StrictHostKeyChecking=yes"));
        let target = args.iter().position(|arg| arg == "--").unwrap();
        assert_eq!(&args[target..], ["--", "192.0.2.1"]);
        assert_eq!(
            CDP_CLI_INPUT,
            format!("terminal length 0\n{CDP_COMMAND}\nexit\n").as_bytes()
        );
    }

    #[test]
    fn classifies_failures_without_echoing_server_supplied_text() {
        for (diagnostics, expected) in [
            (
                "exec request failed on channel 0\r\n",
                SshFailure::ExecUnavailable,
            ),
            (
                "Permission denied (keyboard-interactive).",
                SshFailure::Authentication,
            ),
            (
                "no matching host key type found. Their offer: ssh-rsa",
                SshFailure::Algorithms,
            ),
            ("Host key verification failed.", SshFailure::UnknownHostKey),
            (
                "REMOTE HOST IDENTIFICATION HAS CHANGED!\nHost key verification failed.",
                SshFailure::ChangedHostKey,
            ),
            (
                "channel 0: open failed: resource shortage",
                SshFailure::CliUnavailable,
            ),
            ("exec request failed on channel 0 extra", SshFailure::Other),
        ] {
            assert_eq!(SshFailure::classify(diagnostics.as_bytes()), expected);
            assert!(!expected.guidance().contains(diagnostics));
        }
    }
}
