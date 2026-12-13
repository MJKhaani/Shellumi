use std::process::{Command, Output};

fn helper_command(prompt: &str, kind: &str, secret: &str) -> Command {
    let mut command = Command::new(env!("CARGO_BIN_EXE_shellumi-app"));
    command
        .arg(prompt)
        .env("SHELLUMI_ASKPASS_MODE", "1")
        .env("SHELLUMI_LOG", "trace")
        .env("SHELLUMI_ASKPASS_TARGET", "deploy@example.test")
        .env("SHELLUMI_ASKPASS_KEY", "/keys/test key")
        .env(
            "SHELLUMI_ASKPASS_PASSWORD_REF",
            "env://SHELLUMI_TEST_SECRET",
        )
        .env(
            "SHELLUMI_ASKPASS_PASSPHRASE_REF",
            "env://SHELLUMI_TEST_SECRET",
        )
        .env("SHELLUMI_TEST_SECRET", secret)
        .env("SSH_ASKPASS_PROMPT", kind)
        .env_remove("SHELLUMI_CREDENTIAL_VAULT_PASSPHRASE")
        .env_remove("SHELLUMI_ASKPASS_VAULT_PORT")
        .env_remove("SHELLUMI_ASKPASS_VAULT_TICKET");
    command
}

fn helper(prompt: &str, kind: &str, secret: &str) -> Output {
    helper_command(prompt, kind, secret).output().unwrap()
}
#[test]
fn helper_rejects_legacy_password_but_keeps_key_passphrase() {
    let output = helper(
        "deploy@example.test's password: ",
        "",
        "test-fixture-credential",
    );
    assert!(!output.status.success());
    assert!(output.stdout.is_empty());

    let output = helper(
        "Enter passphrase for key '/keys/test key': ",
        "",
        "test-fixture-credential",
    );
    assert!(output.status.success());
    assert_eq!(output.stdout, b"test-fixture-credential\n");
    assert!(output.stderr.is_empty());
}

#[test]
fn helper_delivers_vault_password_only_to_matching_password_prompt_once() {
    use shellumi_core::{ssh_password_handoff::SshPasswordHandoff, SecretString};
    let handoff = SshPasswordHandoff::new(
        SecretString::new("vault-fixture-password".into()),
        std::time::Duration::from_secs(30),
    )
    .unwrap();
    let ask = |prompt: &str, kind: &str| {
        helper_command(prompt, kind, "wrong-store-fixture")
            .env("SHELLUMI_ASKPASS_VAULT_PORT", handoff.port().to_string())
            .env(
                "SHELLUMI_ASKPASS_VAULT_TICKET",
                handoff.helper_ticket().expose_secret(),
            )
            .output()
            .unwrap()
    };
    for (prompt, kind) in [
        ("deploy@example.test's password: ", "confirm"),
        ("operator@other.test's password: ", ""),
        ("Enter passphrase for key '/keys/test key': ", ""),
    ] {
        let output = ask(prompt, kind);
        assert!(!output.status.success());
        assert!(output.stdout.is_empty());
    }
    let output = ask("deploy@example.test's password: ", "");
    assert!(output.status.success());
    assert_eq!(output.stdout, b"vault-fixture-password\n");
    assert!(output.stderr.is_empty());
    let output = ask("deploy@example.test's password: ", "");
    assert!(!output.status.success());
    assert!(output.stdout.is_empty());
}
#[test]
fn helper_fails_closed_with_only_secret_free_diagnostic() {
    for (prompt, kind, secret) in [
        ("deploy@example.test's password:", "confirm", "fixture"),
        (
            "Are you sure you want to continue connecting?",
            "",
            "fixture",
        ),
        ("Verification code:", "", "fixture"),
        ("Password:", "", "fixture"),
        ("root@example.test's password:", "", "fixture"),
        ("Enter passphrase for key '/other':", "", "fixture"),
        (
            "Enter passphrase for key '/keys/test key': ",
            "",
            "bad\ncredential",
        ),
    ] {
        let output = helper(prompt, kind, secret);
        assert!(!output.status.success());
        assert!(output.stdout.is_empty());
        let expected = if secret.contains('\n') {
            "Shellumi SSH credential helper: Unsupported credential format."
        } else {
            "Shellumi SSH credential helper: Unsupported authentication prompt."
        };
        let stderr = std::str::from_utf8(&output.stderr).unwrap();
        assert_eq!(stderr.trim_end_matches(['\r', '\n']), expected);
        assert!(!stderr.contains(secret));
    }
}
