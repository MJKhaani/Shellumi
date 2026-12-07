//! Exercise the real packaged desktop binary's credential-free helper entry point.
use std::path::Path;
use std::process::{Command, Output};

const FINGERPRINT: &str = "SHA256:01234567890123456789012345678901234567890+/";
const ENDPOINT: &str = "router.test (192.0.2.10)";

fn helper(report: &Path, prompt_parts: &[&str], approval: &str) -> Output {
    Command::new(env!("CARGO_BIN_EXE_shellumi-app"))
        .args(prompt_parts)
        .env("SHELLUMI_ASKPASS_MODE", "1")
        .env("SHELLUMI_ASKPASS_TRUST_REPORT", report)
        .env("SHELLUMI_ASKPASS_TRUST_APPROVAL", approval)
        .output()
        .unwrap()
}

#[test]
fn desktop_askpass_reports_rsa_and_returns_only_explicitly_approved_fingerprint() {
    let dir = tempfile::tempdir().unwrap();
    let report = dir.path().join("probe.json");
    let prefix = format!("The authenticity of host '{ENDPOINT}' can't be established.\r\nRSA key fingerprint is: {FINGERPRINT}\r\n");
    let final_prompt = "Are you sure you want to continue connecting (yes/no/[fingerprint])?";
    let parts = [
        prefix.as_str(),
        "This key is not known by any other names.",
        final_prompt,
    ];
    let first = helper(&report, &parts, "");
    assert!(!first.status.success());
    assert!(first.stdout.is_empty());
    let json: serde_json::Value = serde_json::from_slice(&std::fs::read(&report).unwrap()).unwrap();
    assert_eq!(json["Fingerprint"]["fingerprint"], FINGERPRINT);
    assert_eq!(json["Fingerprint"]["endpoint"], ENDPOINT);

    std::fs::remove_file(&report).unwrap();
    let wrong = serde_json::to_string(&("other.test", FINGERPRINT)).unwrap();
    let rejected = helper(&report, &parts, &wrong);
    assert!(!rejected.status.success());
    assert!(rejected.stdout.is_empty());
    std::fs::remove_file(&report).unwrap();
    let exact = serde_json::to_string(&(ENDPOINT, FINGERPRINT)).unwrap();
    let approved = helper(&report, &parts, &exact);
    assert!(approved.status.success());
    assert_eq!(
        String::from_utf8_lossy(&approved.stdout).trim(),
        FINGERPRINT
    );
    assert!(!report.exists());
}

#[test]
fn desktop_askpass_surfaces_unrecognized_prompt_without_recording_its_text() {
    let dir = tempfile::tempdir().unwrap();
    let report = dir.path().join("probe.json");
    let unsupported = helper(&report, &["Unrecognized synthetic prompt"], "");
    assert!(!unsupported.status.success());
    assert!(unsupported.stdout.is_empty());
    assert_eq!(
        std::fs::read_to_string(report).unwrap(),
        "\"UnsupportedPrompt\""
    );
}

#[test]
fn desktop_askpass_legacy_yes_is_bound_to_the_approved_endpoint_and_key() {
    let dir = tempfile::tempdir().unwrap();
    let report = dir.path().join("probe.json");
    let prompt = format!("The authenticity of host '{ENDPOINT}' can't be established.\r\nRSA key fingerprint is {FINGERPRINT}.\r\nAre you sure you want to continue connecting (yes/no)?");
    let approval = serde_json::to_string(&(ENDPOINT, FINGERPRINT)).unwrap();
    let first = helper(&report, &[&prompt], "");
    assert!(!first.status.success());
    assert!(first.stdout.is_empty());
    assert!(report.exists());
    std::fs::remove_file(&report).unwrap();
    for prompt in [
        &prompt,
        &prompt.replace(".\r\nAre you sure", "\r\nAre you sure"),
    ] {
        let approved = helper(&report, &[prompt], &approval);
        assert!(approved.status.success());
        assert_eq!(String::from_utf8_lossy(&approved.stdout).trim(), "yes");
        assert!(!report.exists());
    }
    let conflict = prompt.replace(
        "established.",
        "established\r\nbut keys of different type are already known for this host.",
    );
    let refused = helper(&report, &[&conflict], &approval);
    assert!(!refused.status.success());
    assert!(refused.stdout.is_empty());
}
