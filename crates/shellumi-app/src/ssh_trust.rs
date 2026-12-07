//! Credential-free OpenSSH host-key checks for saved desktop SSH sessions.
//! OpenSSH owns handshake verification and known_hosts writes. The subsequent
//! credential-bearing connection still uses StrictHostKeyChecking=yes.
use shellumi_core::connection::ConnectionPlan;
use std::{
    io::{BufRead, BufReader, Read, Write},
    path::{Path, PathBuf},
    process::{Command, Stdio},
    sync::{
        atomic::{AtomicBool, Ordering},
        Mutex,
    },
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
        replacement: Option<Box<KeyReplacement>>,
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
// Serialize Shellumi's own writes so a concurrent first-use enrollment cannot
// be lost between the rotation's snapshot comparison and atomic rename.
static KNOWN_HOSTS_WRITE: Mutex<()> = Mutex::new(());

pub(super) fn check(
    plan: &ConnectionPlan,
    approval: Option<(&str, &str)>,
) -> Result<HostTrust, String> {
    let _write = if approval.is_some() {
        Some(
            KNOWN_HOSTS_WRITE
                .lock()
                .map_err(|_| "Could not lock SSH host-key enrollment.")?,
        )
    } else {
        None
    };
    check_with_known_hosts(plan, approval, None)
}

fn check_with_known_hosts(
    plan: &ConnectionPlan,
    approval: Option<(&str, &str)>,
    staged: Option<&Path>,
) -> Result<HostTrust, String> {
    if plan.jump_host.is_some() {
        return Ok(HostTrust::ConfiguredRoute);
    }
    let config = effective_ssh_config(plan)?;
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
    let mut args = trust_arguments(&plan.ssh_arguments);
    if let Some(path) = staged {
        if !path
            .parent()
            .is_some_and(|dir| rotation_config_allowed(&config, dir))
        {
            return Err("The effective SSH host-key policy changed during review.".into());
        }
        let path = known_hosts_option_path(path)
            .ok_or("Could not safely use the staged known-host file.")?;
        args.splice(
            0..0,
            ["-o".to_owned(), format!("UserKnownHostsFile={path}")],
        );
    }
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
    let warning = |expected| {
        diagnostic.lines().any(|line| {
            line.trim_matches(|ch: char| ch == '@' || ch.is_ascii_whitespace()) == expected
        })
    };
    if warning("WARNING: REVOKED HOST KEY DETECTED!") {
        tracing::warn!("OpenSSH rejected a revoked host key");
        return Err("The SSH server key is revoked. No login was started. Verify this host through a trusted channel.".into());
    }
    let negotiated = diagnostic
        .lines()
        .find_map(|line| line.strip_prefix("debug1: Server host key: "))
        .and_then(|key| key.split_ascii_whitespace().last());
    if warning("WARNING: REMOTE HOST IDENTIFICATION HAS CHANGED!") {
        let presented = diagnostic
            .lines()
            .find_map(|line| line.trim().strip_prefix("SHA256:"))
            .map(|suffix| format!("SHA256:{}", suffix.trim_end_matches('.')))
            .filter(|value| is_fingerprint(value));
        // Never offer replacement from a staging probe or during enrollment.
        let mut trust = changed(&config, presented.clone());
        if let HostTrust::Changed {
            saved, replacement, ..
        } = &mut trust
        {
            if let Some(fingerprint) = presented.filter(|value| {
                approval.is_none()
                    && staged.is_none()
                    && saved.len() == 1
                    && negotiated == Some(value.as_str())
            }) {
                *replacement =
                    replacement_candidate(&config, &diagnostic, fingerprint).map(Box::new);
            }
        }
        return Ok(trust);
    }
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

fn effective_ssh_config(plan: &ConnectionPlan) -> Result<String, String> {
    let output = run(Command::new("ssh").arg("-G").args(&plan.ssh_arguments))?;
    let config = String::from_utf8_lossy(&output);
    if !config.lines().any(|line| line.starts_with("hostname ")) {
        return Err("OpenSSH could not resolve this host’s configuration.".into());
    }
    Ok(config.into_owned())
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
    HostTrust::Changed {
        presented,
        saved,
        replacement: None,
    }
}

const MAX_KNOWN_HOSTS_SIZE: u64 = 4 * 1024 * 1024;

#[derive(Debug, PartialEq, Eq)]
pub(super) struct KeyReplacement {
    path: PathBuf,
    endpoint: String,
    fingerprint: String,
    original: Vec<u8>,
    removed: Vec<u8>,
}

/// Restrict management to an exact, single-name entry in the ordinary per-user
/// file. Other entries (including hashed names, lists, and site policy) are
/// intentionally left to OpenSSH administrators.
fn replacement_candidate(
    config: &str,
    diagnostic: &str,
    fingerprint: String,
) -> Option<KeyReplacement> {
    let endpoint = lookup_name(config)?;
    if !endpoint.is_ascii()
        || !valid_endpoint(&endpoint)
        || endpoint.starts_with('-')
        || endpoint
            .bytes()
            .any(|b| b",*?!|".contains(&b) || b == 92 || b.is_ascii_whitespace())
    {
        return None;
    }
    let dir = crate::data_path::user_home_dir()?.join(".ssh");
    let path = dir.join("known_hosts");
    if !std::fs::symlink_metadata(&dir).ok()?.file_type().is_dir() {
        return None;
    }
    if !rotation_config_allowed(config, &dir) {
        return None;
    }
    let (offending_file, number) = diagnostic.lines().find_map(|line| {
        let (_, location) = line.strip_prefix("Offending ")?.split_once(" key in ")?;
        let (file, number) = location.rsplit_once(':')?;
        Some((Path::new(file), number.parse::<usize>().ok()?))
    })?;
    if offending_file.canonicalize().ok()? != path.canonicalize().ok()? {
        return None;
    }
    let original = read_known_hosts(&path)?;
    // -F understands aliases, hashed names and multiple-key records. It must
    // agree with OpenSSH's precise offending record before we stage anything.
    let matched = run(Command::new("ssh-keygen")
        .args(["-F", &endpoint, "-f"])
        .arg(&path))
    .ok()?;
    let matched = std::str::from_utf8(&matched).ok()?;
    let mut matched = matched
        .lines()
        .filter(|line| !line.starts_with('#') && !line.trim().is_empty());
    let entry = matched.next()?;
    if matched.next().is_some() {
        return None;
    }
    let removed = remove_exact_record(&original, &endpoint, number, entry)?;
    Some(KeyReplacement {
        path,
        endpoint,
        fingerprint,
        original,
        removed,
    })
}

fn rotation_config_allowed(config: &str, ssh_dir: &Path) -> bool {
    config
        .lines()
        .find_map(|line| line.strip_prefix("userknownhostsfile "))
        .is_some_and(|files| ordinary_known_host_files(files, ssh_dir))
        && matches!(ssh_dir.join("known_hosts2").symlink_metadata(),
            Err(error) if error.kind() == std::io::ErrorKind::NotFound)
        && config.lines().any(|line| line == "checkhostip no")
        && !config.lines().any(|line| {
            line.strip_prefix("knownhostscommand ")
                .is_some_and(|v| v != "none")
        })
}

fn ordinary_known_host_files(files: &str, ssh_dir: &Path) -> bool {
    if matches!(
        files,
        "~/.ssh/known_hosts" | "~/.ssh/known_hosts ~/.ssh/known_hosts2"
    ) {
        return true;
    }
    let first = ssh_dir.join("known_hosts");
    let second = ssh_dir.join("known_hosts2");
    let (Some(first), Some(second)) = (first.to_str(), second.to_str()) else {
        return false;
    };
    // -G can print either expanded platform paths or slash-normalized paths.
    let normalize = |value: &str| value.replace(char::from(92), "/");
    let files = normalize(files);
    let first = normalize(first);
    files == first || files == format!("{first} {}", normalize(second))
}

fn read_known_hosts(path: &Path) -> Option<Vec<u8>> {
    let meta = path.symlink_metadata().ok()?;
    if !meta.file_type().is_file() || meta.len() > MAX_KNOWN_HOSTS_SIZE {
        return None;
    }
    let mut bytes = Vec::new();
    std::fs::File::open(path)
        .ok()?
        .take(MAX_KNOWN_HOSTS_SIZE + 1)
        .read_to_end(&mut bytes)
        .ok()?;
    (bytes.len() as u64 <= MAX_KNOWN_HOSTS_SIZE).then_some(bytes)
}

fn remove_exact_record(
    original: &[u8],
    endpoint: &str,
    number: usize,
    entry: &str,
) -> Option<Vec<u8>> {
    let mut lines = original.split_inclusive(|&byte| byte == b'\n');
    let index = number.checked_sub(1)?;
    let line = lines.nth(index)?;
    let next = std::str::from_utf8(line)
        .ok()?
        .trim_end_matches(['\r', '\n']);
    if next != entry || next.split_ascii_whitespace().next()? != endpoint {
        return None;
    }
    let mut removed = Vec::with_capacity(original.len() - line.len());
    for (i, record) in original.split_inclusive(|&byte| byte == b'\n').enumerate() {
        if i != index {
            removed.extend_from_slice(record);
        }
    }
    Some(removed)
}

fn known_hosts_option_path(path: &Path) -> Option<String> {
    let path = path.to_str()?.replace('\\', "/");
    if path
        .chars()
        .any(|ch| ch.is_control() || matches!(ch, '"' | '%' | '$'))
    {
        return None;
    }
    Some(format!("\"{path}\""))
}

/// Let OpenSSH enroll the verified key into an isolated copy before changing
/// the real file. If the server, route or original file changes, do not commit.
pub(super) fn replace_verified_key(
    plan: &ConnectionPlan,
    expected: &KeyReplacement,
) -> Result<(), String> {
    const CHANGED: &str = "The SSH key, route or known-host file changed during review. Reconnect and verify it again.";
    const FAILED: &str = "Could not safely update the saved SSH key. No login was started.";
    let _write = KNOWN_HOSTS_WRITE.lock().map_err(|_| FAILED)?;
    let HostTrust::Changed {
        replacement: Some(current),
        ..
    } = check_with_known_hosts(plan, None, None)?
    else {
        return Err(CHANGED.into());
    };
    if current.as_ref() != expected {
        return Err(CHANGED.into());
    }
    let parent = expected.path.parent().ok_or(FAILED)?;
    let mut staged = tempfile::NamedTempFile::new_in(parent).map_err(|_| FAILED)?;
    let mut retained = expected.removed.clone();
    if !retained.is_empty() && !retained.ends_with(b"\n") {
        retained.push(b'\n');
    }
    staged.write_all(&retained).map_err(|_| FAILED)?;
    staged.flush().map_err(|_| FAILED)?;
    // The fingerprint must be re-observed from the same expected endpoint
    // using the staged file. We never accept a bare affirmative to a mismatch.
    let HostTrust::Unknown {
        endpoint,
        fingerprint,
    } = check_with_known_hosts(plan, None, Some(staged.path()))?
    else {
        return Err(CHANGED.into());
    };
    if fingerprint != expected.fingerprint
        || !matches_lookup_endpoint(&endpoint, &expected.endpoint)
    {
        return Err(CHANGED.into());
    }
    if check_with_known_hosts(plan, Some((&endpoint, &fingerprint)), Some(staged.path()))?
        != HostTrust::Ready
    {
        return Err(CHANGED.into());
    }
    let mut output = tempfile::NamedTempFile::new_in(parent).map_err(|_| FAILED)?;
    let enrolled = read_known_hosts(staged.path()).ok_or(FAILED)?;
    let added = enrolled.strip_prefix(retained.as_slice()).ok_or(FAILED)?;
    if added.is_empty()
        || !added.ends_with(b"\n")
        || added.split_inclusive(|&byte| byte == b'\n').count() != 1
    {
        return Err(FAILED.into());
    }
    output.write_all(&enrolled).map_err(|_| FAILED)?;
    output.as_file().sync_all().map_err(|_| FAILED)?;
    let config = effective_ssh_config(plan)?;
    if !rotation_config_allowed(&config, parent)
        || lookup_name(&config).as_deref() != Some(expected.endpoint.as_str())
        || read_known_hosts(&expected.path).as_deref() != Some(expected.original.as_slice())
    {
        return Err(CHANGED.into());
    }
    output.persist(&expected.path).map_err(|_| FAILED)?;
    // The ordinary file and system policy must still verify the key.
    if check_with_known_hosts(plan, Some((&endpoint, &fingerprint)), None)? != HostTrust::Ready {
        return Err(CHANGED.into());
    }
    tracing::info!("Replaced one individually verified SSH host key");
    Ok(())
}

fn matches_lookup_endpoint(challenge: &str, lookup: &str) -> bool {
    challenge
        .split_once(" (")
        .is_some_and(|(host, address)| host == lookup && address.ends_with(')'))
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
            "-F" => {
                if source.next().is_some_and(|value| value == "none") {
                    args.extend(["-F".into(), "none".into()]);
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
        .is_some_and(|arg| arg == "-G" || arg == "-l" || arg == "-F");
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
    let separator = parts.next()?;
    if !matches!(separator, "is:" | "is") {
        return None;
    }
    let raw_fingerprint = parts.next()?;
    let fingerprint = raw_fingerprint.strip_suffix('.').unwrap_or(raw_fingerprint);
    if !is_fingerprint(fingerprint) {
        return None;
    }
    // OpenSSH can include visual art, DNS details and names of other hosts
    // using the same public key. Require the exact final confirmation, and
    // don't interpret or display any of that supplemental text.
    let mut tail = parts.rev();
    let reply = match tail.next()? {
        "(yes/no/[fingerprint])?" => PromptReply::Fingerprint,
        "(yes/no)?" if separator == "is" => PromptReply::LegacyYes,
        _ => return None,
    };
    for token in [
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
    fn recognizes_older_windows_rsa_prompts_without_terminal_punctuation() {
        let prompt = format!("The authenticity of host 'router.test (192.0.2.10)' can't be established.\r\nRSA key fingerprint is {FP}\r\nAre you sure you want to continue connecting (yes/no)?");
        assert_eq!(
            first_use_prompt(&prompt),
            Some((
                "router.test (192.0.2.10)".into(),
                FP,
                false,
                PromptReply::LegacyYes
            ))
        );
        let modern = prompt.replace("(yes/no)?", "(yes/no/[fingerprint])?");
        assert_eq!(
            first_use_prompt(&modern).unwrap().3,
            PromptReply::Fingerprint
        );
        let invalid = prompt.replace("can't be established.", "has changed.");
        assert!(first_use_prompt(&invalid).is_none());
    }

    #[test]
    fn host_key_rotation_preserves_every_other_byte_and_rejects_nonliteral_matches() {
        let original =
            b"# entry comments\r\nrouter.test ssh-rsa AAAA first\r\nother.test ssh-rsa BBBB\r\n";
        let exact = "router.test ssh-rsa AAAA first";
        assert_eq!(
            remove_exact_record(original, "router.test", 2, exact).as_deref(),
            Some(b"# entry comments\r\nother.test ssh-rsa BBBB\r\n".as_slice())
        );
        assert!(remove_exact_record(original, "router.test", 3, exact).is_none());
        assert!(
            remove_exact_record(original, "router.test", 2, "router.test ssh-rsa AAAAB").is_none()
        );
        for shared in [
            "router.test,other.test ssh-rsa AAAA",
            "|1|salt|hash ssh-rsa AAAA",
            "@revoked router.test ssh-rsa AAAA",
            "*.test ssh-rsa AAAA",
        ] {
            assert!(remove_exact_record(shared.as_bytes(), "router.test", 1, shared).is_none());
        }
    }

    #[test]
    fn host_key_rotation_checks_effective_file_set_and_port_scoped_endpoint() {
        let dir = Path::new("/test users/sample/.ssh");
        let primary = "/test users/sample/.ssh/known_hosts";
        let secondary = "/test users/sample/.ssh/known_hosts2";
        assert!(ordinary_known_host_files(
            &format!("{primary} {secondary}"),
            dir
        ));
        assert!(!ordinary_known_host_files(
            &format!("{primary} /etc/site-trust"),
            dir
        ));
        assert!(matches_lookup_endpoint(
            "[router.test]:2222 (192.0.2.10)",
            "[router.test]:2222"
        ));
        assert!(!matches_lookup_endpoint(
            "router.test (192.0.2.10)",
            "[router.test]:2222"
        ));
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
            "-F",
            "none",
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
        assert!(args.windows(2).any(|pair| pair == ["-F", "none"]));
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
