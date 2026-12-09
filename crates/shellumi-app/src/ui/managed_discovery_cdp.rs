//! Capture a read-only CDP report from one explicitly selected, trusted SSH device.
use shellumi_core::connection::{
    append_legacy_ssh_options, supported_legacy_ssh_options, ConnectionPlan,
};
use shellumi_core::infrastructure::cdp::{parse_detailed_switches, CdpSwitch};
use shellumi_core::{AuthMethod, Identity, SshDestination};
use std::io::Read;
use std::process::Stdio;
use std::sync::mpsc::{self, TryRecvError};
use std::time::{Duration, Instant};

const CDP_COMMAND: &str = "show cdp neighbors detail";
const CDP_CAPTURE_LIMIT: usize = 1024 * 1024;
const CDP_DEADLINE: Duration = Duration::from_secs(20);
const CAPTURE_ERROR: &str =
    "CDP could not be read. Verify this switch’s SSH host key, saved identity, and support for running a CDP detail command over SSH.";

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

fn capture_arguments(plan: &ConnectionPlan, legacy_options: &[(String, String)]) -> Vec<String> {
    let mut args = vec!["-F".to_owned(), "none".into(), "-T".into()];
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
    args.push(CDP_COMMAND.into());
    args
}

fn read_cdp_report(plan: &ConnectionPlan, legacy: bool) -> Result<String, &'static str> {
    let legacy_options = if legacy {
        supported_legacy_ssh_options()
    } else {
        Vec::new()
    };
    let mut command = shellumi_core::process::background_command("ssh");
    command
        .args(capture_arguments(plan, &legacy_options))
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::null());
    if !plan.uses_askpass() {
        command.env_remove("SSH_ASKPASS");
        command.env_remove("SSH_ASKPASS_REQUIRE");
    }
    for (name, value) in
        crate::askpass::environment(plan).map_err(|_| "credential helper unavailable")?
    {
        command.env(name, value);
    }
    let mut child = command.spawn().map_err(|_| "cannot start OpenSSH")?;
    let result = (|| {
        let stdout = child.stdout.take().ok_or("unable to read command output")?;
        let (send, receive) = mpsc::sync_channel(1);
        std::thread::Builder::new()
            .name("discovery-cdp-output".into())
            .spawn(move || {
                let mut bytes = Vec::new();
                let result = stdout
                    .take(CDP_CAPTURE_LIMIT as u64 + 1)
                    .read_to_end(&mut bytes)
                    .map(|_| bytes);
                let _ = send.send(result);
            })
            .map_err(|_| "unable to start output reader")?;

        let deadline = Instant::now() + CDP_DEADLINE;
        let mut output = None;
        let mut completed = false;
        while Instant::now() < deadline {
            if output.is_none() {
                match receive.try_recv() {
                    Ok(Ok(bytes)) if bytes.len() <= CDP_CAPTURE_LIMIT => output = Some(bytes),
                    Ok(Ok(_)) => return Err("command output exceeded size limit"),
                    Ok(Err(_)) | Err(TryRecvError::Disconnected) => {
                        return Err("could not read command output")
                    }
                    Err(TryRecvError::Empty) => (),
                }
            }
            if !completed {
                if let Some(status) = child.try_wait().map_err(|_| "could not wait for OpenSSH")? {
                    if !status.success() {
                        return Err("OpenSSH did not complete successfully");
                    }
                    completed = true;
                }
            }
            if completed {
                if let Some(bytes) = output.take() {
                    return String::from_utf8(bytes).map_err(|_| "command output was not UTF-8");
                }
            }
            std::thread::sleep(Duration::from_millis(20));
        }
        Err("command deadline exceeded")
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

/// Call only on a background worker after the user selects this specific target.
pub(super) async fn collect(
    destination: SshDestination,
    identity: Identity,
    legacy: bool,
) -> Result<Vec<CdpSwitch>, String> {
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
    let plan = ConnectionPlan::new(destination, Some(&identity), None).map_err(|_| {
        tracing::debug!("Could not prepare saved identity for CDP capture");
        "The selected identity cannot be used to read CDP.".to_owned()
    })?;
    if password_identity && plan.password_ref.is_none() {
        tracing::debug!("Rejected missing SSH password reference for CDP capture");
        return Err("The selected identity does not have a saved SSH password.".into());
    }
    tracing::debug!("Starting bounded CDP capture for one explicitly selected switch");
    let output = read_cdp_report(&plan, legacy).map_err(|reason| {
        tracing::warn!(reason, "CDP capture stopped");
        CAPTURE_ERROR.to_owned()
    })?;
    parse_detailed_switches(&output).map_err(|error| error.to_string())
}

#[cfg(test)]
mod tests {
    use super::{capture_arguments, is_direct_host, CDP_COMMAND};
    use shellumi_core::{connection::ConnectionPlan, SshDestination};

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
        let args = capture_arguments(&plan, options);
        assert_eq!(&args[..3], ["-F", "none", "-T"]);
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
}
