//! OpenSSH helper with separate credential and credential-free trust modes.
use shellumi_core::connection::{askpass_reference, is_askpass_secret_supported, ConnectionPlan};
use shellumi_core::{
    ssh_password_handoff::{receive_ssh_password, SshPasswordHandoff, SshPasswordHandoffRevoker},
    SecretString,
};
use shellumi_terminal::TerminalCommand;

const IMPORTED_PASSPHRASE: &str = "SHELLUMI_ASKPASS_IMPORTED_PASSPHRASE";
const VAULT_HANDOFF_PORT: &str = "SHELLUMI_ASKPASS_VAULT_PORT";
const VAULT_HANDOFF_TICKET: &str = "SHELLUMI_ASKPASS_VAULT_TICKET";

pub(super) fn executable() -> Result<String, String> {
    let executable = std::env::current_exe()
        .map_err(|e| e.to_string())?
        .into_os_string()
        .into_string()
        .map_err(|_| "The askpass executable path is not UTF-8.")?;
    #[cfg(windows)]
    let executable = if executable.contains(' ') && !executable.starts_with('"') {
        format!("\"{executable}\"")
    } else {
        executable
    };
    Ok(executable)
}

pub(super) fn environment(plan: &ConnectionPlan) -> Result<Vec<(String, String)>, String> {
    // Legacy consumers only accept a direct reference. Until they own a
    // scoped handoff, fail closed rather than falling back to interactive auth.
    if plan.uses_vault_password() {
        return Err("This SSH launch path does not yet support vault passwords.".into());
    }
    environment_parts(plan)
}

fn environment_parts(plan: &ConnectionPlan) -> Result<Vec<(String, String)>, String> {
    tracing::debug!(
        saved_password = plan.uses_vault_password(),
        saved_passphrase = plan.passphrase_ref.is_some(),
        "Resolved OpenSSH credential helper policy"
    );
    if plan.passphrase_ref.is_none() && !plan.uses_vault_password() {
        return Ok(Vec::new());
    }
    // The helper performs the secure-store lookup itself. Doing it here as
    // well causes duplicate OS authorization prompts without proving delivery.
    credential_environment(plan)
}

fn credential_environment(plan: &ConnectionPlan) -> Result<Vec<(String, String)>, String> {
    let executable = executable()?;
    let mut env = vec![
        ("SSH_ASKPASS".into(), executable),
        ("SSH_ASKPASS_REQUIRE".into(), "force".into()),
        ("DISPLAY".into(), "shellumi:0".into()),
        ("SHELLUMI_ASKPASS_MODE".into(), "1".into()),
        (
            "SHELLUMI_ASKPASS_TARGET".into(),
            format!(
                "{}@{}",
                plan.destination.username(),
                plan.destination.host()
            ),
        ),
    ];
    for (key, value) in [
        ("SHELLUMI_ASKPASS_PASSWORD_REF", None),
        (
            "SHELLUMI_ASKPASS_PASSPHRASE_REF",
            plan.passphrase_ref.as_ref(),
        ),
        ("SHELLUMI_ASKPASS_KEY", plan.identity_file.as_ref()),
    ] {
        env.push((key.into(), value.cloned().unwrap_or_default()));
    }
    // Clear the confirmation flag: only OpenSSH's own invocation may set it.
    env.push(("SSH_ASKPASS_PROMPT".into(), String::new()));
    env.push(("SHELLUMI_ASKPASS_TRUST_REPORT".into(), String::new()));
    env.push(("SHELLUMI_ASKPASS_TRUST_APPROVAL".into(), String::new()));
    env.push((IMPORTED_PASSPHRASE.into(), String::new()));
    env.push((VAULT_HANDOFF_PORT.into(), String::new()));
    env.push((VAULT_HANDOFF_TICKET.into(), String::new()));
    Ok(env)
}
pub(super) fn command(
    program: &str,
    arguments: Vec<String>,
    plan: &ConnectionPlan,
) -> Result<TerminalCommand, String> {
    let mut command = TerminalCommand::new(program).args(arguments);
    for (key, value) in environment(plan)? {
        command = command.env(key, value);
    }
    Ok(command)
}
/// One SSH process, not a reusable environment. Retain this until the
/// process finishes authenticating (or moves the resource into a PTY command).
pub(crate) struct ProcessCredentials {
    environment: Vec<(String, String)>,
    handoff: Option<SshPasswordHandoff>,
}

impl ProcessCredentials {
    pub(crate) fn environment(&self) -> &[(String, String)] {
        &self.environment
    }

    pub(crate) fn into_sftp(self) -> shellumi_core::sftp::SftpProcessCredentials {
        shellumi_core::sftp::SftpProcessCredentials {
            environment: self.environment,
            owner: self
                .handoff
                .map(|handoff| Box::new(handoff) as Box<dyn Send>),
        }
    }

    pub(crate) fn attach(
        self,
        mut command: TerminalCommand,
    ) -> (TerminalCommand, Option<SshPasswordHandoffRevoker>) {
        for (key, value) in self.environment {
            command = command.env(key, value);
        }
        if let Some(handoff) = self.handoff {
            let revoker = handoff.revoker();
            (command.with_launch_resource(handoff), Some(revoker))
        } else {
            (command, None)
        }
    }
}

/// Call only for a validated destination and a process within a live scope.
pub(crate) fn process_credentials(plan: &ConnectionPlan) -> Result<ProcessCredentials, String> {
    let mut environment = environment_parts(plan)?;
    let handoff = plan
        .prepare_vault_password_handoff(std::time::Duration::from_secs(45))
        .map_err(|_| "Could not prepare the unlocked vault's SSH password.")?;
    if let Some(handoff) = &handoff {
        environment.retain(|(key, _)| key != VAULT_HANDOFF_PORT && key != VAULT_HANDOFF_TICKET);
        environment.push((VAULT_HANDOFF_PORT.into(), handoff.port().to_string()));
        environment.push((
            VAULT_HANDOFF_TICKET.into(),
            handoff.helper_ticket().expose_secret().to_owned(),
        ));
    }
    Ok(ProcessCredentials {
        environment,
        handoff,
    })
}

/// Only for the freshly generated password of an encrypted staging copy.
pub(crate) fn imported_key_credentials(
    plan: &ConnectionPlan,
    passphrase: SecretString,
) -> Result<ProcessCredentials, String> {
    if plan.identity_file.is_none() || plan.passphrase_ref.is_some() || plan.uses_vault_password() {
        return Err("Invalid imported SSH staging identity.".into());
    }
    let mut environment = credential_environment(plan)?;
    let handoff = SshPasswordHandoff::new(passphrase, std::time::Duration::from_secs(45))
        .map_err(|_| "Could not prepare the SSH staging passphrase.")?;
    environment.retain(|(key, _)| {
        key != VAULT_HANDOFF_PORT && key != VAULT_HANDOFF_TICKET && key != IMPORTED_PASSPHRASE
    });
    environment.push((IMPORTED_PASSPHRASE.into(), "1".into()));
    environment.push((VAULT_HANDOFF_PORT.into(), handoff.port().to_string()));
    environment.push((
        VAULT_HANDOFF_TICKET.into(),
        handoff.helper_ticket().expose_secret().to_owned(),
    ));
    Ok(ProcessCredentials {
        environment,
        handoff: Some(handoff),
    })
}

fn allows_handoff_prompt(
    prompt: &str,
    kind: Option<&str>,
    target: &str,
    key: Option<&str>,
    imported: bool,
) -> bool {
    if imported {
        askpass_reference(prompt, kind, target, key, None, Some("staging")) == Some("staging")
    } else {
        askpass_reference(prompt, kind, target, None, Some("password"), None) == Some("password")
    }
}

/// Only called after authorizing a foreground SSH operation and confirming trust.
pub(super) fn authorized_foreground_ssh(
    arguments: Vec<String>,
    plan: &ConnectionPlan,
) -> Result<(TerminalCommand, Option<SshPasswordHandoffRevoker>), String> {
    Ok(process_credentials(plan)?.attach(TerminalCommand::new("ssh").args(arguments)))
}

pub(super) fn run() -> i32 {
    fn invoke() -> Result<(), String> {
        let env = |name| std::env::var(name).ok().filter(|value| !value.is_empty());
        if let Some(report) = env("SHELLUMI_ASKPASS_TRUST_REPORT") {
            // Some Win32 argument conversions split the multiline public
            // prompt. Do not apply this normalization to credential prompts.
            let parts: Vec<_> = std::env::args().skip(1).collect();
            let prompt = parts.join(" ");
            return super::ssh_trust::answer_probe(&prompt, std::path::Path::new(&report))
                .map_err(str::to_owned);
        }
        let prompt = std::env::args().nth(1).ok_or("Missing askpass prompt.")?;
        let target = env("SHELLUMI_ASKPASS_TARGET").ok_or("Missing authentication target.")?;
        let key = env("SHELLUMI_ASKPASS_KEY");
        let passphrase = env("SHELLUMI_ASKPASS_PASSPHRASE_REF");
        let kind = env("SSH_ASKPASS_PROMPT");
        let secret = match (env(VAULT_HANDOFF_PORT), env(VAULT_HANDOFF_TICKET)) {
            (Some(port), Some(ticket)) => {
                // Password and staging passphrase handoffs authorize disjoint
                // prompts. No trust or keyboard-interactive prompt can use either.
                if !allows_handoff_prompt(
                    &prompt,
                    kind.as_deref(),
                    &target,
                    key.as_deref(),
                    env(IMPORTED_PASSPHRASE).as_deref() == Some("1"),
                ) {
                    return Err("Unsupported authentication prompt.".into());
                }
                let port = port
                    .parse::<u16>()
                    .map_err(|_| "Invalid vault password handoff.")?;
                receive_ssh_password(port, &SecretString::new(ticket))
                    .map_err(|_| "Vault password handoff expired or was revoked.")?
            }
            (None, None) => {
                let reference = askpass_reference(
                    &prompt,
                    kind.as_deref(),
                    &target,
                    key.as_deref(),
                    None,
                    passphrase.as_deref(),
                )
                .ok_or("Unsupported authentication prompt.")?;
                let store = shellumi_core::default_credential_store();
                shellumi_core::resolve_secret_from_ref(&*store, reference)
                    .map_err(|_| "Could not resolve credential.")?
                    .ok_or("Credential is unavailable.")?
            }
            _ => return Err("Invalid vault password handoff.".into()),
        };
        if !is_askpass_secret_supported(secret.expose_secret()) {
            return Err("Unsupported credential format.".into());
        }
        use std::io::Write;
        let mut stdout = std::io::stdout().lock();
        stdout
            .write_all(secret.expose_secret().as_bytes())
            .map_err(|_| "Could not supply credential.")?;
        stdout
            .write_all(b"\n")
            .map_err(|_| "Could not supply credential.")?;
        stdout
            .flush()
            .map_err(|_| "Could not flush credential response.")?;
        Ok(())
    }
    match invoke() {
        Ok(()) => {
            tracing::debug!("OpenSSH credential helper completed");
            0
        }
        Err(reason) => {
            // stderr is separate from the credential response on stdout.
            // Only fixed, secret-free reasons from invoke() are emitted.
            eprintln!("Shellumi SSH credential helper: {reason}");
            tracing::warn!(reason, "OpenSSH credential helper rejected request");
            1
        }
    }
}

#[cfg(test)]
mod tests {
    use super::allows_handoff_prompt;

    #[test]
    fn imported_key_handoff_is_bound_to_the_staged_file_prompt() {
        let target = "user@example.test";
        let path = Some("/private/session/identity");
        let correct = "Enter passphrase for key '/private/session/identity': ";
        let other = "Enter passphrase for key '/private/other/identity': ";
        let password = "user@example.test's password: ";
        assert!(allows_handoff_prompt(correct, None, target, path, true));
        assert!(!allows_handoff_prompt(correct, None, target, path, false));
        assert!(!allows_handoff_prompt(
            correct,
            Some("confirm"),
            target,
            path,
            true
        ));
        assert!(!allows_handoff_prompt(other, None, target, path, true));
        assert!(!allows_handoff_prompt(password, None, target, path, true));
        assert!(allows_handoff_prompt(password, None, target, path, false));
    }
}
