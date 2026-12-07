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
    ConfiguredRoute,
    LegacyRequired(LegacyNegotiation),
    Unknown {
        endpoint: String,
        fingerprint: String,
    },
    Changed {
        presented: Option<String>,
        saved: Vec<String>,
    },
}

#[derive(Debug, PartialEq, Eq)]
pub(super) struct LegacyNegotiation {
    category: &'static str,
    offered: Vec<String>,
}

impl LegacyNegotiation {
    fn from_diagnostic(stderr: &str) -> Option<Self> {
        stderr.lines().find_map(|line| {
            let line = line.strip_prefix("Unable to negotiate with ")?;
            let (_, failure) = line.split_once(": no matching ")?;
            let (category, offers) = failure.split_once(" found. Their offer: ")?;
            let category = match category {
                "host key type" => "HostKeyAlgorithms",
                "key exchange method" => "KexAlgorithms",
                "cipher" => "Ciphers",
                "MAC" => "MACs",
                _ => return None,
            };
            let offered: Vec<_> = offers.trim().split(',').map(str::to_owned).collect();
            if offered.is_empty()
                || offered.len() > 64
                || offered.iter().any(|name| {
                    name.is_empty()
                        || name.len() > 128
                        || !name
                            .bytes()
                            .all(|byte| byte.is_ascii_alphanumeric() || b"-_.@+".contains(&byte))
                })
            {
                return None;
            }
            Some(Self { category, offered })
        })
    }

    pub(super) fn overlaps(&self, options: &[(String, String)]) -> bool {
        options.iter().any(|(category, names)| {
            category == self.category
                && names.strip_prefix('+').is_some_and(|names| {
                    names
                        .split(',')
                        .any(|name| self.offered.iter().any(|offer| offer == name))
                })
        })
    }
}

#[derive(serde::Serialize, serde::Deserialize)]
enum ProbeReport {
    Fingerprint {
        endpoint: String,
        fingerprint: String,
        already_known: bool,
    },
    UnsupportedPrompt,
}

const TIMEOUT: Duration = Duration::from_secs(20);
const MAX_OUTPUT: u64 = 128 * 1024;

pub(super) fn check(
    plan: &ConnectionPlan,
    approval: Option<(&str, &str)>,
) -> Result<HostTrust, String> {
    if plan.jump_host.is_some() {
        return Ok(HostTrust::ConfiguredRoute);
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
            Ok(HostTrust::ConfiguredRoute)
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
        .env_remove("SHELLUMI_ASKPASS_TARGET")
        .env_remove("SHELLUMI_ASKPASS_KEY")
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
    if diagnostic
        .lines()
        .any(|line| line.trim() == "@       WARNING: REVOKED HOST KEY DETECTED!               @")
    {
        tracing::warn!("OpenSSH rejected a revoked host key");
        return Err("The SSH server key is revoked. No login was started. Verify this host through a trusted channel.".into());
    }
    let negotiated = diagnostic
        .lines()
        .find_map(|line| line.strip_prefix("debug1: Server host key: "))
        .and_then(|key| key.split_ascii_whitespace().last());
    if report.exists() {
        let data =
            std::fs::read_to_string(report).map_err(|_| "Could not read the SSH trust prompt.")?;
        let report =
            serde_json::from_str::<ProbeReport>(&data).map_err(|_| "Invalid SSH trust prompt.")?;
        let ProbeReport::Fingerprint {
            endpoint,
            fingerprint,
            already_known,
        } = report
        else {
            return Err("OpenSSH showed a host-key prompt Shellumi could not safely read. No login was started. Verify and enroll the server’s fingerprint using OpenSSH, then reconnect.".into());
        };
        if !is_fingerprint(&fingerprint)
            || !valid_endpoint(&endpoint)
            || negotiated != Some(fingerprint.as_str())
        {
            return Err("The SSH host fingerprint could not be verified against the handshake. No login was started.".into());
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
        if negotiated != Some(approved) {
            return Err("The server advertised a different key after approval. No saved credentials were used.".into());
        }
    } else if let Some(legacy) = LegacyNegotiation::from_diagnostic(&diagnostic) {
        return Ok(HostTrust::LegacyRequired(legacy));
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
        "VisualHostKey=no",
        "NoHostAuthenticationForLocalhost=no",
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
                let line = line.strip_suffix(b"\n").unwrap_or(line);
                let line = line.strip_suffix(b"\r").unwrap_or(line);
                if !is_config
                    && line.starts_with(b"Authenticated to ")
                    && line.ends_with(b"using \"none\".")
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

#[derive(Debug, PartialEq, Eq)]
enum PromptReply {
    Fingerprint,
    LegacyYes,
}

fn first_use_prompt(prompt: &str) -> Option<(String, &str, bool, PromptReply)> {
    // Win32 builds may deliver CRLF or flatten line boundaries when spawning
    // askpass. Ignore whitespace between tokens, not the prompt structure.
    if prompt.len() > 8192 {
        return None;
    }
    let mut parts = prompt.split_ascii_whitespace();
    for token in ["The", "authenticity", "of", "host"] {
        if parts.next()? != token {
            return None;
        }
    }
    let mut endpoint = String::new();
    for token in parts.by_ref() {
        if token == "can't" {
            break;
        }
        if !endpoint.is_empty() {
            endpoint.push(' ');
        }
        endpoint.push_str(token);
        if endpoint.len() > 514 {
            return None;
        }
    }
    let endpoint = endpoint.strip_prefix('\'')?.strip_suffix('\'')?;
    if !valid_endpoint(endpoint) || parts.next()? != "be" {
        return None;
    }
    let already_known = match parts.next()? {
        "established." => false,
        "established" => {
            for token in [
                "but",
                "keys",
                "of",
                "different",
                "type",
                "are",
                "already",
                "known",
                "for",
                "this",
                "host.",
            ] {
                if parts.next()? != token {
                    return None;
                }
            }
            true
        }
        _ => return None,
    };
    let algorithm = parts.next()?;
    if algorithm.len() > 32
        || !algorithm
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-')
        || parts.next()? != "key"
        || parts.next()? != "fingerprint"
    {
        return None;
    }
    let (fingerprint, reply, ending) = match parts.next()? {
        "is:" => (
            parts.next()?,
            PromptReply::Fingerprint,
            "(yes/no/[fingerprint])?",
        ),
        "is" => (
            parts.next()?.strip_suffix('.')?,
            PromptReply::LegacyYes,
            "(yes/no)?",
        ),
        _ => return None,
    };
    if !is_fingerprint(fingerprint) {
        return None;
    }
    // OpenSSH can include visual art, DNS details and names of other hosts
    // using the same public key. Require the exact final confirmation, and
    // don't interpret or display any of that supplemental text.
    let mut tail = parts.rev();
    for token in [
        ending,
        "connecting",
        "continue",
        "to",
        "want",
        "you",
        "sure",
        "you",
        "Are",
    ] {
        if tail.next()? != token {
            return None;
        }
    }
    Some((endpoint.to_owned(), fingerprint, already_known, reply))
}

/// Dedicated helper mode, with no path to the credential store. An ordinary
/// SSH authentication prompt cannot reach this mode during the real session.
pub(super) fn answer_probe(prompt: &str, report: &std::path::Path) -> Result<(), &'static str> {
    let Some((endpoint, fingerprint, already_known, reply)) = first_use_prompt(prompt) else {
        write_report(report, &ProbeReport::UnsupportedPrompt)?;
        return Err("Unsupported host-key prompt.");
    };
    let approval = std::env::var("SHELLUMI_ASKPASS_TRUST_APPROVAL")
        .ok()
        .and_then(|value| serde_json::from_str::<(String, String)>(&value).ok());
    if !already_known
        && approval
            .as_ref()
            .map(|(host, key)| (host.as_str(), key.as_str()))
            == Some((endpoint.as_str(), fingerprint))
    {
        // Older OpenSSH only accepts yes/no. Only send yes for its exact
        // first-contact format after matching the explicitly approved endpoint
        // plus SHA-256 pin. A changed-key prompt never enters this branch.
        let response = match reply {
            PromptReply::Fingerprint => fingerprint,
            PromptReply::LegacyYes => "yes",
        };
        let mut stdout = std::io::stdout().lock();
        writeln!(stdout, "{response}")
            .and_then(|()| stdout.flush())
            .map_err(|_| "Could not return the approved public fingerprint.")?;
        tracing::debug!(
            "Answered a first-contact challenge for an explicitly approved SSH fingerprint"
        );
        return Ok(());
    }
    write_report(
        report,
        &ProbeReport::Fingerprint {
            endpoint,
            fingerprint: fingerprint.to_owned(),
            already_known,
        },
    )?;
    Err("The SSH host fingerprint is not approved.")
}

fn write_report(report: &std::path::Path, value: &ProbeReport) -> Result<(), &'static str> {
    let file = std::fs::OpenOptions::new()
        .create_new(true)
        .write(true)
        .open(report)
        .map_err(|_| "Could not record the SSH trust prompt.")?;
    serde_json::to_writer(file, value).map_err(|_| "Could not record the SSH trust prompt.")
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
            Some((
                "[2001:db8::1]:2222 (2001:db8::1)".to_owned(),
                FP,
                false,
                PromptReply::Fingerprint
            ))
        );
        let conflict = prompt.replace(
            "established.",
            "established\nbut keys of different type are already known for this host.",
        );
        assert_eq!(
            first_use_prompt(&conflict),
            Some((
                "[2001:db8::1]:2222 (2001:db8::1)".to_owned(),
                FP,
                true,
                PromptReply::Fingerprint
            ))
        );
        assert!(first_use_prompt(&prompt.replace(FP, "SHA256:wrong")).is_none());
        assert!(first_use_prompt("Password:").is_none());
    }

    #[test]
    fn recognizes_flattened_windows_rsa_host_key_prompt() {
        let prompt = format!("The authenticity of host 'router.test (192.0.2.10)' can't be established.\r\nRSA key fingerprint is: {FP}\r\nThis key is not known by any other names.\r\nAre you sure you want to continue connecting (yes/no/[fingerprint])? ");
        for rendered in [
            prompt.clone(),
            prompt
                .split_ascii_whitespace()
                .collect::<Vec<_>>()
                .join(" "),
        ] {
            assert_eq!(
                first_use_prompt(&rendered),
                Some((
                    "router.test (192.0.2.10)".into(),
                    FP,
                    false,
                    PromptReply::Fingerprint
                ))
            );
        }
        let conflict = prompt.replace(
            "established.",
            "established\r\nbut keys of different type are already known for this host.",
        );
        assert!(first_use_prompt(&conflict).unwrap().2);
        let arbitrary = format!("Keyboard-interactive prompt with {FP} Are you sure you want to continue connecting (yes/no/[fingerprint])?");
        assert!(first_use_prompt(&arbitrary).is_none());
        assert!(
            first_use_prompt(&prompt.replace("(yes/no/[fingerprint])?", "(yes/no)?")).is_none()
        );
    }

    #[test]
    fn recognizes_older_openssh_yes_no_only_for_the_exact_first_contact_format() {
        let prompt = format!("The authenticity of host 'router.test (192.0.2.10)' can't be established.\nRSA key fingerprint is {FP}.\nAre you sure you want to continue connecting (yes/no)?");
        assert_eq!(
            first_use_prompt(&prompt),
            Some((
                "router.test (192.0.2.10)".into(),
                FP,
                false,
                PromptReply::LegacyYes
            ))
        );
        assert!(first_use_prompt("Warning: the RSA host key differs from the key for the IP address.\nAre you sure you want to continue connecting (yes/no)?").is_none());
    }

    #[test]
    fn legacy_retry_requires_a_matching_transport_offer_supported_by_the_client() {
        let options = [("HostKeyAlgorithms".into(), "+ssh-rsa".into())];
        let rsa = "Unable to negotiate with 192.0.2.10 port 22: no matching host key type found. Their offer: ssh-rsa,ssh-dss";
        assert!(LegacyNegotiation::from_diagnostic(rsa)
            .unwrap()
            .overlaps(&options));
        assert!(
            !LegacyNegotiation::from_diagnostic(&rsa.replace("ssh-rsa,", ""))
                .unwrap()
                .overlaps(&options)
        );
        for other in [
            "Permission denied (publickey,password).",
            "ssh: connect to host 192.0.2.10 port 22: Connection refused",
            "@    WARNING: REMOTE HOST IDENTIFICATION HAS CHANGED!     @",
            "Unable to negotiate with 192.0.2.10 port 22: no matching host key type found. Their offer: -o StrictHostKeyChecking=no",
        ] {
            assert!(LegacyNegotiation::from_diagnostic(other).is_none());
        }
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
