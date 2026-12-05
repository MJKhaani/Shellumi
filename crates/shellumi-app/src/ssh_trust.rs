//! Credential-free OpenSSH host-key checks for saved desktop SSH sessions.
//! OpenSSH owns handshake verification and known_hosts writes. The subsequent
//! credential-bearing connection still uses StrictHostKeyChecking=yes.
use shellumi_core::connection::ConnectionPlan;
use std::{
    io::{BufRead, BufReader, Read, Write},
    process::{Command, Stdio},
    sync::atomic::{AtomicBool, Ordering},
    time::{Duration, Instant},
};

#[derive(Debug, PartialEq, Eq)]
pub(super) enum HostTrust {
    Ready,
    Unknown {
        endpoint: String,
        fingerprint: String,
    },
    Changed {
        presented: Option<String>,
        saved: Vec<String>,
    },
}

const TIMEOUT: Duration = Duration::from_secs(20);
const MAX_OUTPUT: u64 = 128 * 1024;

pub(super) fn check(
    plan: &ConnectionPlan,
    approval: Option<(&str, &str)>,
) -> Result<HostTrust, String> {
    if !plan.uses_askpass() || plan.jump_host.is_some() {
        return Ok(HostTrust::Ready);
    }
    let g = run(Command::new("ssh").arg("-G").args(&plan.ssh_arguments))?;
    let config = String::from_utf8_lossy(&g);
    if !config.lines().any(|line| line.starts_with("hostname ")) {
        return Err("OpenSSH could not resolve this host’s configuration.".into());
    }
    if config.lines().any(|line| {
        ["proxycommand ", "proxyjump "].iter().any(|prefix| {
            line.strip_prefix(prefix)
                .is_some_and(|value| value != "none")
        })
    }) {
        // Never substitute a direct connection for a configured proxy route.
        return if approval.is_some() {
            Err("The OpenSSH route changed after approval. Reconnect to verify again.".into())
        } else {
            Ok(HostTrust::Ready)
        };
    }

    let directory = tempfile::tempdir().map_err(|_| "Could not prepare the SSH trust check.")?;
    let report = directory.path().join("fingerprint.json");
    let executable = super::askpass::executable()?;
    let args = trust_arguments(&plan.ssh_arguments);
    let output = run(Command::new("ssh")
        .args(&args)
        .env("SSH_ASKPASS", executable)
        .env("SSH_ASKPASS_REQUIRE", "force")
        .env("DISPLAY", "shellumi:0")
        .env_remove("SSH_AUTH_SOCK")
        .env_remove("SSH_ASKPASS_PROMPT")
        .env_remove("SHELLUMI_ASKPASS_PASSWORD_REF")
        .env_remove("SHELLUMI_ASKPASS_PASSPHRASE_REF")
        .env("SHELLUMI_ASKPASS_MODE", "1")
        .env("SHELLUMI_ASKPASS_TRUST_REPORT", &report)
        .env(
            "SHELLUMI_ASKPASS_TRUST_APPROVAL",
            approval
                .map(|pair| serde_json::to_string(&pair).unwrap_or_default())
                .unwrap_or_default(),
        ))?;
    let diagnostic = String::from_utf8_lossy(&output);
    if diagnostic
        .lines()
        .any(|line| line.trim() == "@    WARNING: REMOTE HOST IDENTIFICATION HAS CHANGED!     @")
    {
        let presented = diagnostic
            .lines()
            .find_map(|line| line.trim().strip_prefix("SHA256:"))
            .map(|suffix| format!("SHA256:{}", suffix.trim_end_matches('.')))
            .filter(|value| is_fingerprint(value));
        return Ok(changed(&config, presented));
    }
    if report.exists() {
        let data =
            std::fs::read_to_string(report).map_err(|_| "Could not read the SSH trust prompt.")?;
        let (endpoint, fingerprint, already_known): (String, String, bool) =
            serde_json::from_str(&data).map_err(|_| "Invalid SSH trust prompt.")?;
        if !is_fingerprint(&fingerprint) || !valid_endpoint(&endpoint) {
            return Err("Invalid SSH trust prompt.".into());
        }
        if already_known {
            return Ok(changed(&config, Some(fingerprint)));
        }
        return Ok(HostTrust::Unknown {
            endpoint,
            fingerprint,
        });
    }
    if let Some((_, approved)) = approval {
        let negotiated = diagnostic
            .lines()
            .find_map(|line| line.strip_prefix("debug1: Server host key: "))
            .and_then(|key| key.split_whitespace().last());
        if negotiated != Some(approved) {
            return Err("The server advertised a different key after approval. No saved credentials were used.".into());
        }
    }
    if diagnostic.lines().any(|line| {
        line.starts_with("debug1: Authentications that can continue:")
            || (line.starts_with("Authenticated to ") && line.ends_with("using \"none\"."))
    }) {
        // Diagnostic classification only. Never authorizes the real connection:
        // the credential subprocess independently verifies the key in strict mode.
        Ok(HostTrust::Ready)
    } else {
        Err("OpenSSH could not verify this server’s identity without credentials. Check reachability, the server’s host-key algorithms, and your OpenSSH configuration.".into())
    }
}

fn changed(config: &str, presented: Option<String>) -> HostTrust {
    tracing::warn!("OpenSSH reported a conflicting host key; saved authentication was not started");
    let saved = lookup_name(config)
        .filter(|name| !name.starts_with('-') && !name.chars().any(char::is_control))
        .and_then(
            |name| match run(Command::new("ssh-keygen").args(["-l", "-F", &name])) {
                Ok(output) => Some(
                    String::from_utf8_lossy(&output)
                        .split_whitespace()
                        .filter(|value| is_fingerprint(value))
                        .take(8)
                        .map(str::to_owned)
                        .collect(),
                ),
                Err(_) => {
                    tracing::debug!(
                        "Could not read fingerprints from the default OpenSSH known_hosts"
                    );
                    None
                }
            },
        )
        .unwrap_or_default();
    HostTrust::Changed { presented, saved }
}

fn lookup_name(config: &str) -> Option<String> {
    let get = |prefix: &str| config.lines().find_map(|line| line.strip_prefix(prefix));
    if let Some(alias) = get("hostkeyalias ").filter(|value| *value != "none") {
        return Some(alias.to_owned());
    }
    let host = get("hostname ")?;
    let port = get("port ")?.parse::<u16>().ok()?;
    Some(if port == 22 {
        host.to_owned()
    } else {
        format!("[{host}]:{port}")
    })
}

fn trust_arguments(connection: &[String]) -> Vec<String> {
    let mut args = vec!["-v".into(), "-N".into()];
    for option in [
        "StrictHostKeyChecking=ask",
        "FingerprintHash=sha256",
        "UpdateHostKeys=no",
        "PreferredAuthentications=none",
        "PubkeyAuthentication=no",
        "PasswordAuthentication=no",
        "KbdInteractiveAuthentication=no",
        "HostbasedAuthentication=no",
        "GSSAPIAuthentication=no",
        "IdentityAgent=none",
        "ControlPath=none",
        "ClearAllForwardings=yes",
        "RemoteCommand=none",
        "PermitLocalCommand=no",
        "ProxyCommand=none",
        "ProxyJump=none",
        "ConnectTimeout=10",
        "ConnectionAttempts=1",
        "BatchMode=no",
    ] {
        args.extend(["-o".into(), option.into()]);
    }
    let mut source = connection.iter();
    while let Some(arg) = source.next() {
        match arg.as_str() {
            "-l" | "-p" => {
                if let Some(value) = source.next() {
                    args.extend([arg.clone(), value.clone()]);
                }
            }
            "-o" => {
                if let Some(value) = source.next().filter(|value| {
                    ["HostKeyAlgorithms=", "KexAlgorithms=", "Ciphers=", "MACs="]
                        .iter()
                        .any(|key| value.starts_with(key))
                }) {
                    args.extend([arg.clone(), value.clone()]);
                }
            }
            "-i" | "-J" => {
                source.next();
            }
            "--" => {
                args.push(arg.clone());
                args.extend(source.next().cloned());
                break;
            }
            _ => {}
        }
    }
    args
}

fn run(command: &mut Command) -> Result<Vec<u8>, String> {
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        command.creation_flags(0x08000000); // CREATE_NO_WINDOW
    }
    let is_config = command
        .get_args()
        .next()
        .is_some_and(|arg| arg == "-G" || arg == "-l");
    let mut child = command
        .stdin(Stdio::null())
        .stdout(if is_config {
            Stdio::piped()
        } else {
            Stdio::null()
        })
        .stderr(if is_config {
            Stdio::null()
        } else {
            Stdio::piped()
        })
        .spawn()
        .map_err(|_| "Could not start the local OpenSSH tool.")?;
    let output: Box<dyn Read + Send> = if is_config {
        Box::new(child.stdout.take().expect("configured piped stdout"))
    } else {
        Box::new(child.stderr.take().expect("configured piped stderr"))
    };
    let authenticated_none = AtomicBool::new(false);
    std::thread::scope(|scope| {
        let flag = &authenticated_none;
        let reader = scope.spawn(move || {
            let mut bytes = Vec::new();
            let mut reader = BufReader::new(output.take(MAX_OUTPUT + 1));
            loop {
                let begin = bytes.len();
                if reader.read_until(b'\n', &mut bytes)? == 0 {
                    return Ok::<_, std::io::Error>(bytes);
                }
                let line = &bytes[begin..];
                if !is_config
                    && line.starts_with(b"Authenticated to ")
                    && line.ends_with(b"using \"none\".\n")
                {
                    flag.store(true, Ordering::Relaxed);
                }
            }
        });
        let deadline = Instant::now() + TIMEOUT;
        let result = loop {
            match child.try_wait() {
                Ok(Some(_)) => break Ok(()),
                Ok(None) if authenticated_none.load(Ordering::Relaxed) => {
                    let _ = child.kill();
                    let _ = child.wait();
                    break Ok(());
                }
                Ok(None) if Instant::now() < deadline => {
                    std::thread::sleep(Duration::from_millis(25))
                }
                _ => {
                    let _ = child.kill();
                    let _ = child.wait();
                    tracing::warn!("Local OpenSSH host-key check expired or could not be observed");
                    break Err("OpenSSH host-key verification timed out or failed.");
                }
            }
        };
        result?;
        let bytes = reader
            .join()
            .map_err(|_| "Could not read OpenSSH output.")?
            .map_err(|_| "Could not read OpenSSH output.")?;
        if bytes.len() as u64 > MAX_OUTPUT {
            return Err("The OpenSSH status output exceeded its limit.".into());
        }
        Ok(bytes)
    })
}

fn is_fingerprint(value: &str) -> bool {
    value.strip_prefix("SHA256:").is_some_and(|digest| {
        digest.len() == 43
            && digest
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'+' || b == b'/')
    })
}

fn valid_endpoint(value: &str) -> bool {
    !value.is_empty() && value.len() <= 512 && !value.chars().any(char::is_control)
}

fn first_use_prompt(prompt: &str) -> Option<(&str, &str, bool)> {
    let mut lines = prompt.lines();
    let first = lines.next()?.strip_prefix("The authenticity of host '")?;
    let (endpoint, suffix) = first.rsplit_once("' can't be established")?;
    let already_known = match suffix {
        "." => false,
        "" if lines.next()? == "but keys of different type are already known for this host." => {
            true
        }
        _ => return None,
    };
    if !valid_endpoint(endpoint)
        || !prompt
            .trim_end()
            .ends_with("Are you sure you want to continue connecting (yes/no/[fingerprint])?")
    {
        return None;
    }
    let (algorithm, fingerprint) = lines.next()?.split_once(" key fingerprint is: ")?;
    if algorithm.is_empty()
        || !algorithm
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-')
    {
        return None;
    }
    is_fingerprint(fingerprint).then_some((endpoint, fingerprint, already_known))
}

/// Dedicated helper mode, with no path to the credential store. An ordinary
/// SSH authentication prompt cannot reach this mode during the real session.
pub(super) fn answer_probe(prompt: &str, report: &std::path::Path) -> Result<(), &'static str> {
    let (endpoint, fingerprint, already_known) =
        first_use_prompt(prompt).ok_or("Unsupported host-key prompt.")?;
    let approval = std::env::var("SHELLUMI_ASKPASS_TRUST_APPROVAL")
        .ok()
        .and_then(|value| serde_json::from_str::<(String, String)>(&value).ok());
    if !already_known
        && approval
            .as_ref()
            .map(|(host, key)| (host.as_str(), key.as_str()))
            == Some((endpoint, fingerprint))
    {
        let mut stdout = std::io::stdout().lock();
        writeln!(stdout, "{fingerprint}")
            .and_then(|()| stdout.flush())
            .map_err(|_| "Could not return the approved public fingerprint.")?;
        tracing::debug!("Returned an explicitly approved SSH host fingerprint");
        return Ok(());
    }
    let file = std::fs::OpenOptions::new()
        .create_new(true)
        .write(true)
        .open(report)
        .map_err(|_| "Could not record the SSH trust prompt.")?;
    serde_json::to_writer(file, &(endpoint, fingerprint, already_known))
        .map_err(|_| "Could not record the SSH trust prompt.")?;
    Err("The SSH host fingerprint is not approved.")
}

#[cfg(test)]
mod tests {
    use super::*;

    const FP: &str = "SHA256:01234567890123456789012345678901234567890+/";

    #[test]
    fn recognizes_a_first_contact_but_not_a_different_existing_key_type() {
        let prompt = format!("The authenticity of host '[2001:db8::1]:2222 (2001:db8::1)' can't be established.\nRSA key fingerprint is: {FP}\nAre you sure you want to continue connecting (yes/no/[fingerprint])? ");
        assert_eq!(
            first_use_prompt(&prompt),
            Some(("[2001:db8::1]:2222 (2001:db8::1)", FP, false))
        );
        let conflict = prompt.replace(
            "established.",
            "established\nbut keys of different type are already known for this host.",
        );
        assert_eq!(
            first_use_prompt(&conflict),
            Some(("[2001:db8::1]:2222 (2001:db8::1)", FP, true))
        );
        assert!(first_use_prompt(&prompt.replace(FP, "SHA256:wrong")).is_none());
        assert!(first_use_prompt("Password:").is_none());
    }

    #[test]
    fn strips_credentials_and_preserves_legacy_host_algorithms() {
        let source = [
            "-p",
            "2222",
            "-l",
            "admin",
            "-i",
            "/keys/private",
            "-o",
            "PreferredAuthentications=password",
            "-o",
            "HostKeyAlgorithms=+ssh-rsa",
            "--",
            "host",
        ]
        .map(str::to_owned);
        let args = trust_arguments(&source);
        for required in [
            "StrictHostKeyChecking=ask",
            "PreferredAuthentications=none",
            "IdentityAgent=none",
            "HostKeyAlgorithms=+ssh-rsa",
        ] {
            assert!(args.iter().any(|arg| arg == required));
        }
        assert!(!args
            .iter()
            .any(|arg| arg == "/keys/private" || arg == "PreferredAuthentications=password"));
        assert_eq!(&args[args.len() - 2..], &source[source.len() - 2..]);
    }

    #[test]
    fn formats_non_default_port_and_respects_alias_for_saved_fingerprint_lookup() {
        assert_eq!(
            lookup_name("hostname 2001:db8::1\nport 2222\n").as_deref(),
            Some("[2001:db8::1]:2222")
        );
        assert_eq!(
            lookup_name("hostname switch\nport 22\nhostkeyalias rack-switch\n").as_deref(),
            Some("rack-switch")
        );
    }
}
