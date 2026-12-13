//! UI-independent identity selection and OpenSSH launch policy.
use crate::{AuthMethod, Identity, SecretString, SshDestination};

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ConnectionPlan {
    pub destination: SshDestination,
    pub ssh_arguments: Vec<String>,
    pub sftp_arguments: Vec<String>,
    pub jump_host: Option<String>,
    pub identity_file: Option<String>,
    pub certificate_file: Option<String>,
    pub authentication_options: Vec<(String, String)>,
    pub password_ref: Option<String>,
    pub passphrase_ref: Option<String>,
    pub(crate) vault_password: Option<SecretString>,
}
impl ConnectionPlan {
    pub fn new(
        destination: SshDestination,
        identity: Option<&Identity>,
        jump: Option<&str>,
    ) -> Result<Self, String> {
        Self::build(destination, identity, jump, None)
    }

    /// Prepare password-only arguments without a Keychain or environment reference.
    /// The password remains redacted and is handed to one launch helper in memory.
    pub fn new_vault_password(
        destination: SshDestination,
        jump: Option<&str>,
        secret: SecretString,
    ) -> Result<Self, String> {
        if !is_askpass_secret_supported(secret.expose_secret())
            || secret.expose_secret().len() > 4096
        {
            return Err(
                "Vault SSH passwords must be one nonempty credential line up to 4096 bytes.".into(),
            );
        }
        Self::build(destination, None, jump, Some(secret))
    }

    fn build(
        destination: SshDestination,
        identity: Option<&Identity>,
        jump: Option<&str>,
        vault_password: Option<SecretString>,
    ) -> Result<Self, String> {
        let mut plan = Self {
            destination,
            ssh_arguments: Vec::new(),
            sftp_arguments: Vec::new(),
            jump_host: jump
                .map(crate::validate_jump_host)
                .transpose()
                .map_err(|e| e.to_string())?,
            identity_file: None,
            certificate_file: None,
            authentication_options: Vec::new(),
            password_ref: None,
            passphrase_ref: None,
            vault_password,
        };
        if plan.vault_password.is_some() {
            plan.authentication_options.extend([
                ("PreferredAuthentications".into(), "password".into()),
                ("NumberOfPasswordPrompts".into(), "1".into()),
            ]);
        }
        if let Some(identity) = identity {
            identity.validate().map_err(|e| e.to_string())?;
            match &identity.auth_method {
                AuthMethod::PublicKey { key_name } => {
                    plan.identity_file = Some(
                        identity
                            .key_path
                            .clone()
                            .or_else(|| {
                                (key_name.contains('/') || key_name.contains('\\'))
                                    .then(|| key_name.clone())
                            })
                            .ok_or("The selected public-key identity needs a key file path.")?,
                    );
                    plan.passphrase_ref = identity.passphrase_secret_ref.clone();
                    plan.authentication_options.extend([
                        ("IdentitiesOnly".into(), "yes".into()),
                        ("PreferredAuthentications".into(), "publickey".into()),
                    ]);
                }
                AuthMethod::Certificate {
                    cert_path,
                    key_path,
                } => {
                    plan.identity_file = Some(
                        identity
                            .key_path
                            .clone()
                            .or_else(|| key_path.clone())
                            .ok_or(
                                "The selected certificate identity needs its private key path.",
                            )?,
                    );
                    plan.certificate_file = Some(
                        identity
                            .certificate_path
                            .clone()
                            .unwrap_or_else(|| cert_path.clone()),
                    );
                    plan.passphrase_ref = identity.passphrase_secret_ref.clone();
                    plan.authentication_options.extend([
                        ("IdentitiesOnly".into(), "yes".into()),
                        ("PreferredAuthentications".into(), "publickey".into()),
                    ]);
                }
                AuthMethod::Password => {
                    plan.password_ref = identity.password_secret_ref.clone();
                    plan.authentication_options
                        .push(("PreferredAuthentications".into(), "password".into()));
                }
                AuthMethod::Agent => {
                    plan.authentication_options.extend([
                        ("PreferredAuthentications".into(), "publickey".into()),
                        ("IdentitiesOnly".into(), "no".into()),
                        ("IdentityFile".into(), "none".into()),
                    ]);
                }
                AuthMethod::Interactive => {
                    plan.authentication_options.push((
                        "PreferredAuthentications".into(),
                        "keyboard-interactive,password".into(),
                    ));
                }
            }
        }
        for path in [plan.identity_file.as_ref(), plan.certificate_file.as_ref()]
            .into_iter()
            .flatten()
        {
            if path.trim().is_empty() || path.chars().any(char::is_control) {
                return Err("Invalid SSH identity file path.".into());
            }
        }
        for reference in [plan.password_ref.as_ref(), plan.passphrase_ref.as_ref()]
            .into_iter()
            .flatten()
        {
            if reference.starts_with("keychain://") {
                crate::parse_keychain_ref(reference).map_err(|e| e.to_string())?;
            } else if let Some(name) = reference.strip_prefix("env://") {
                if name.is_empty() || !name.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_')
                {
                    return Err("Invalid credential environment reference.".into());
                }
            } else {
                return Err("Credentials must use keychain:// or env:// references.".into());
            }
        }
        let mut base = plan
            .destination
            .openssh_arguments_with_jump(jump)
            .map_err(|e| e.to_string())?;
        if plan.uses_askpass() {
            for arg in &mut base {
                if arg == "StrictHostKeyChecking=ask" {
                    *arg = "StrictHostKeyChecking=yes".into();
                }
            }
        }
        // Identity options precede the destination and all paths are separate argv values.
        let mut options = Vec::new();
        if let Some(path) = &plan.identity_file {
            options.extend(["-i".into(), path.clone()]);
        }
        if let Some(path) = &plan.certificate_file {
            options.extend(["-o".into(), certificate_option(path)]);
        }
        for (key, value) in &plan.authentication_options {
            options.extend(["-o".into(), format!("{key}={value}")]);
        }
        let target = base.pop().ok_or("Missing SSH destination.")?;
        if base.last().is_some_and(|arg| arg == "--") {
            base.pop();
        }
        base.extend(options.clone());
        base.extend(["--".into(), target]);
        plan.ssh_arguments = base;
        let strict = if plan.uses_askpass() { "yes" } else { "ask" };
        let mut sftp = vec![
            "-o".into(),
            format!("StrictHostKeyChecking={strict}"),
            "-o".into(),
            "ForwardAgent=no".into(),
            "-P".into(),
            plan.destination.port().to_string(),
        ];
        if let Some(jump) = jump {
            sftp.extend([
                "-J".into(),
                crate::validate_jump_host(jump).map_err(|e| e.to_string())?,
            ]);
        }
        sftp.extend(options);
        let host = plan.destination.host();
        let host = if host.parse::<std::net::Ipv6Addr>().is_ok() {
            format!("[{host}]")
        } else {
            host.to_owned()
        };
        sftp.extend([
            "--".into(),
            format!("{}@{host}", plan.destination.username()),
        ]);
        plan.sftp_arguments = sftp;
        Ok(plan)
    }
    /// Explicit, per-host compatibility for servers that only offer RSA/SHA-1 host signatures.
    /// Append to modern OpenSSH defaults; never change known-host verification or user authentication.
    pub fn with_legacy_rsa_host_key(mut self, enabled: bool) -> Self {
        if enabled {
            let option = ("HostKeyAlgorithms".to_owned(), "+ssh-rsa".to_owned());
            let argument = format!("{}={}", option.0, option.1);
            for args in [&mut self.ssh_arguments, &mut self.sftp_arguments] {
                if let Some(index) = args.iter().position(|arg| arg == "--") {
                    args.splice(index..index, ["-o".to_owned(), argument.clone()]);
                }
            }
            self.authentication_options.push(option);
        }
        self
    }

    pub fn uses_askpass(&self) -> bool {
        self.password_ref.is_some()
            || self.passphrase_ref.is_some()
            || self.vault_password.is_some()
    }

    pub fn uses_vault_password(&self) -> bool {
        self.vault_password.is_some()
    }

    pub fn prepare_vault_password_handoff(
        &self,
        lifetime: std::time::Duration,
    ) -> std::io::Result<Option<crate::ssh_password_handoff::SshPasswordHandoff>> {
        self.vault_password
            .as_ref()
            .map(|secret| {
                crate::ssh_password_handoff::SshPasswordHandoff::new(secret.clone(), lifetime)
            })
            .transpose()
    }
}

/// Discover legacy algorithms supported by the actual OpenSSH client. Never pass
/// an unavailable algorithm to OpenSSH: even one unknown name can abort a connection.
pub fn supported_legacy_ssh_options() -> Vec<(String, String)> {
    legacy_ssh_options(|query| {
        let mut command = std::process::Command::new("ssh");
        #[cfg(windows)]
        {
            use std::os::windows::process::CommandExt;
            // The desktop caller is a GUI process. These are background
            // capability queries, not the interactive PTY session.
            command.creation_flags(0x0800_0000); // CREATE_NO_WINDOW
        }
        let output = command.args(["-Q", query]).output().ok()?;
        output.status.success().then(|| {
            String::from_utf8_lossy(&output.stdout)
                .lines()
                .map(str::to_owned)
                .collect()
        })
    })
}

fn legacy_ssh_options(mut query: impl FnMut(&str) -> Option<Vec<String>>) -> Vec<(String, String)> {
    let categories: &[(&str, &[&str])] = &[
        (
            "KexAlgorithms",
            &[
                "diffie-hellman-group1-sha1",
                "diffie-hellman-group14-sha1",
                "diffie-hellman-group-exchange-sha1",
            ],
        ),
        ("HostKeyAlgorithms", &["ssh-rsa", "ssh-dss"]),
        ("PubkeyAcceptedAlgorithms", &["ssh-rsa", "ssh-dss"]),
        (
            "Ciphers",
            &[
                "aes128-cbc",
                "aes192-cbc",
                "aes256-cbc",
                "3des-cbc",
                "blowfish-cbc",
                "cast128-cbc",
                "arcfour",
                "arcfour128",
                "arcfour256",
            ],
        ),
        (
            "MACs",
            &[
                "hmac-sha1",
                "hmac-sha1-96",
                "hmac-md5",
                "hmac-md5-96",
                "hmac-sha1-etm@openssh.com",
                "hmac-ripemd160",
                "hmac-ripemd160@openssh.com",
            ],
        ),
    ];
    categories
        .iter()
        .filter_map(|(name, candidates)| {
            let available = query(name)?;
            let selected: Vec<_> = candidates
                .iter()
                .copied()
                .filter(|candidate| available.iter().any(|value| value == candidate))
                .collect();
            (!selected.is_empty()).then(|| (name.to_string(), format!("+{}", selected.join(","))))
        })
        .collect()
}

/// Append legacy algorithms to modern defaults, replacing the narrower existing
/// per-host RSA option rather than letting OpenSSH's first-value-wins rule mask it.
/// Only terminal SSH arguments are modified; SFTP plans remain unchanged.
pub fn append_legacy_ssh_options(arguments: &mut Vec<String>, options: &[(String, String)]) {
    let Some(mut end) = arguments.iter().position(|arg| arg == "--") else {
        return;
    };
    for (name, value) in options {
        let prefix = format!("{name}=");
        let existing = (1..end)
            .find(|&index| arguments[index - 1] == "-o" && arguments[index].starts_with(&prefix));
        if let Some(index) = existing {
            arguments[index] = format!("{name}={value}");
        } else {
            arguments.splice(end..end, ["-o".to_owned(), format!("{name}={value}")]);
            end += 2;
        }
    }
}

/// SSHv1 is deliberately an explicit interactive Plink connection, never an
/// automatic downgrade of OpenSSH. No passwords, keys or forwarding options.
pub fn ssh_v1_plink_arguments(destination: &SshDestination) -> Vec<String> {
    vec![
        "-ssh".into(),
        "-1".into(),
        "-t".into(),
        "-noagent".into(),
        "-a".into(),
        "-P".into(),
        destination.port().to_string(),
        "-l".into(),
        destination.username().to_owned(),
        destination.host().to_owned(),
    ]
}

/// Read the device-local per-host compatibility choice. Missing or malformed values fail closed.
pub fn legacy_rsa_host_key_enabled(config: Option<&str>) -> bool {
    config
        .and_then(|raw| serde_json::from_str::<serde_json::Value>(raw).ok())
        .and_then(|value| value.get("legacy_rsa_host_key").and_then(|v| v.as_bool()))
        .unwrap_or(false)
}

/// Quote a path for OpenSSH's own `-o` configuration parser (not a shell).
pub fn certificate_option(path: &str) -> String {
    format!(
        "CertificateFile=\"{}\"",
        path.replace('\\', "\\\\").replace('"', "\\\"")
    )
}

/// OpenSSH AskPass accepts a single, non-empty credential line.
pub fn is_askpass_secret_supported(value: &str) -> bool {
    !value.is_empty() && !value.contains(['\r', '\n', '\0'])
}

/// Authorize only a client-generated password/key-passphrase prompt. Host trust,
/// confirmation, keyboard-interactive challenges and arbitrary remote prompts fail closed.
pub fn askpass_reference<'a>(
    prompt: &str,
    kind: Option<&str>,
    target: &str,
    key: Option<&str>,
    password_ref: Option<&'a str>,
    passphrase_ref: Option<&'a str>,
) -> Option<&'a str> {
    if kind.is_some() {
        return None;
    }
    let prompt = prompt.trim_end();
    if prompt == format!("{target}'s password:") {
        return password_ref;
    }
    if let Some(key) = key {
        if prompt == format!("Enter passphrase for key '{key}':") {
            return passphrase_ref;
        }
    }
    None
}
#[cfg(test)]
mod tests {
    use super::*;
    fn destination() -> SshDestination {
        SshDestination::new("2001:db8::1", "deploy", 2222).unwrap()
    }
    #[test]
    fn explicit_keys_and_certificates_are_separate_arguments_and_keep_verification() {
        let mut identity = crate::NewIdentity::new(
            "Certificate",
            "deploy",
            AuthMethod::Certificate {
                cert_path: "/keys/cert.pub".into(),
                key_path: Some("/keys/key with spaces".into()),
            },
        )
        .unwrap();
        identity.passphrase_secret_ref = Some("keychain://shellumi/key".into());
        let saved = Identity {
            id: 1,
            name: identity.name,
            username: identity.username,
            auth_method: identity.auth_method,
            password_secret_ref: None,
            key_path: None,
            passphrase_secret_ref: identity.passphrase_secret_ref,
            certificate_path: None,
            tags: vec![],
            comment: None,
            created_at: None,
            updated_at: None,
        };
        let plan = ConnectionPlan::new(destination(), Some(&saved), Some("jump.example")).unwrap();
        assert!(plan.ssh_arguments.contains(&"/keys/key with spaces".into()));
        assert!(plan
            .ssh_arguments
            .contains(&certificate_option("/keys/cert.pub")));
        assert!(plan
            .ssh_arguments
            .contains(&"StrictHostKeyChecking=yes".into()));
        assert!(plan.ssh_arguments.contains(&"ForwardAgent=no".into()));
        assert!(plan.sftp_arguments.contains(&"-P".into()));
        assert!(!plan.sftp_arguments.contains(&"-p".into()));
        assert!(!plan
            .ssh_arguments
            .iter()
            .any(|arg| arg.contains("keychain://")));
    }
    #[test]
    fn default_connections_and_authentication_options_precede_destination() {
        let plan = ConnectionPlan::new(destination(), None, None).unwrap();
        assert_eq!(plan.ssh_arguments, destination().openssh_arguments());
        assert!(!plan.uses_askpass());
        let separator = plan
            .sftp_arguments
            .iter()
            .position(|arg| arg == "--")
            .unwrap();
        assert_eq!(separator, plan.sftp_arguments.len() - 2);
        assert_eq!(plan.sftp_arguments.last().unwrap(), "deploy@[2001:db8::1]");
        assert!(!plan.sftp_arguments.contains(&"-l".into()));
        assert!(
            ConnectionPlan::new(destination(), None, Some("jump; touch /tmp/injected")).is_err()
        );
    }

    #[test]
    fn legacy_algorithms_only_include_supported_names_and_preserve_verification() {
        let options = legacy_ssh_options(|category| match category {
            "KexAlgorithms" => Some(vec!["diffie-hellman-group1-sha1".into()]),
            "HostKeyAlgorithms" => Some(vec!["ssh-rsa".into(), "ssh-dss".into()]),
            "Ciphers" => Some(vec!["aes128-cbc".into()]),
            _ => None,
        });
        let mut plan = ConnectionPlan::new(destination(), None, None)
            .unwrap()
            .with_legacy_rsa_host_key(true);
        let sftp = plan.sftp_arguments.clone();
        append_legacy_ssh_options(&mut plan.ssh_arguments, &options);
        assert!(plan
            .ssh_arguments
            .contains(&"KexAlgorithms=+diffie-hellman-group1-sha1".into()));
        assert!(plan
            .ssh_arguments
            .contains(&"HostKeyAlgorithms=+ssh-rsa,ssh-dss".into()));
        assert_eq!(
            plan.ssh_arguments
                .iter()
                .filter(|arg| arg.starts_with("HostKeyAlgorithms="))
                .count(),
            1
        );
        assert!(plan
            .ssh_arguments
            .contains(&"StrictHostKeyChecking=ask".into()));
        assert_eq!(plan.sftp_arguments, sftp);
        assert!(!plan
            .ssh_arguments
            .iter()
            .any(|arg| arg.contains("3des-cbc")));
    }

    #[test]
    fn ssh_v1_requires_explicit_plink_protocol_argument() {
        let args = ssh_v1_plink_arguments(&destination());
        assert!(args.contains(&"-1".into()));
        assert!(args.contains(&"-noagent".into()));
        assert!(!args.contains(&"-pw".into()));
        assert!(!args.contains(&"-batch".into()));
    }

    #[test]
    fn legacy_rsa_is_explicit_and_preserves_host_verification() {
        let normal = ConnectionPlan::new(destination(), None, None).unwrap();
        assert_eq!(normal.clone().with_legacy_rsa_host_key(false), normal);
        assert!(!legacy_rsa_host_key_enabled(None));
        assert!(!legacy_rsa_host_key_enabled(Some(
            r#"{"legacy_rsa_host_key":"true"}"#
        )));
        assert!(legacy_rsa_host_key_enabled(Some(
            r#"{"legacy_rsa_host_key":true}"#
        )));

        let plan = normal.with_legacy_rsa_host_key(true);
        for args in [&plan.ssh_arguments, &plan.sftp_arguments] {
            let index = args.iter().position(|arg| arg == "--").unwrap();
            assert!(args[..index].contains(&"HostKeyAlgorithms=+ssh-rsa".into()));
            assert!(args[..index].contains(&"StrictHostKeyChecking=ask".into()));
            assert!(args[..index].contains(&"ForwardAgent=no".into()));
        }
        assert_eq!(
            plan.authentication_options,
            vec![("HostKeyAlgorithms".into(), "+ssh-rsa".into())]
        );
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn certificate_paths_survive_openssh_configuration_parser() {
        let path = "/keys/certificate with spaces and \"quotes\".pub";
        let output = crate::process::background_command("/usr/bin/ssh")
            .args([
                "-G",
                "-F",
                "/dev/null",
                "-o",
                &certificate_option(path),
                "example.test",
            ])
            .output()
            .unwrap();
        assert!(
            output.status.success(),
            "{}",
            String::from_utf8_lossy(&output.stderr)
        );
        assert!(
            String::from_utf8_lossy(&output.stdout).contains(&format!("certificatefile {path}"))
        );
    }

    #[test]
    fn askpass_rejects_host_keys_mfa_and_other_identities() {
        assert_eq!(
            askpass_reference(
                "deploy@host's password: ",
                None,
                "deploy@host",
                None,
                Some("keychain://a/b"),
                None
            ),
            Some("keychain://a/b")
        );
        for prompt in [
            "Are you sure you want to continue connecting (yes/no)?",
            "Password:",
            "Verification code:",
            "root@other's password:",
        ] {
            assert!(askpass_reference(
                prompt,
                None,
                "deploy@host",
                None,
                Some("keychain://a/b"),
                None
            )
            .is_none());
        }
        assert!(askpass_reference(
            "deploy@host's password:",
            Some("confirm"),
            "deploy@host",
            None,
            Some("keychain://a/b"),
            None
        )
        .is_none());
        assert_eq!(
            askpass_reference(
                "Enter passphrase for key '/keys/key':",
                None,
                "deploy@host",
                Some("/keys/key"),
                None,
                Some("env://KEY_PASS")
            ),
            Some("env://KEY_PASS")
        );
        assert!(askpass_reference(
            "Enter passphrase for key '/other':",
            None,
            "deploy@host",
            Some("/keys/key"),
            None,
            Some("env://KEY_PASS")
        )
        .is_none());
    }
}
