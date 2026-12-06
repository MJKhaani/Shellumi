use std::process::Command;

#[test]
fn winrm_cli_rejects_invalid_targets_without_echoing_supplied_credentials() {
    for args in [
        vec!["winrm", "probe", "http://127.0.0.1/wsman"],
        vec![
            "winrm",
            "probe",
            "https://test:do-not-print@127.0.0.1/wsman",
        ],
        vec!["winrm", "probe"],
        vec!["winrm", "connect", "https://127.0.0.1/wsman"],
    ] {
        let output = Command::new(env!("CARGO_BIN_EXE_shellumi-cli"))
            .args(&args)
            .output()
            .expect("run shellumi-cli");
        assert!(!output.status.success());
        let stderr = String::from_utf8_lossy(&output.stderr);
        let expected = if args.len() == 2 {
            "Usage: shellumi-cli winrm probe"
        } else {
            "WinRM"
        };
        assert!(stderr.contains(expected), "{stderr}");
        assert!(!String::from_utf8_lossy(&output.stdout).contains("do-not-print"));
        assert!(!stderr.contains("do-not-print"));
    }
}
