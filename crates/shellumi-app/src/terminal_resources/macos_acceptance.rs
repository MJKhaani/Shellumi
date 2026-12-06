//! Run the fixed Darwin metrics command against the macOS CI runner itself.
use super::*;

#[test]
#[ignore = "requires the native macOS sysctl, top, and netstat tools"]
fn darwin_monitor_acceptance_native() {
    let output = std::process::Command::new("/bin/sh")
        // This is the same compile-time probe sent to a supported SSH host.
        .args(["-c", HOST_PROBE])
        .output()
        .expect("start native Darwin metrics fixture");
    assert!(output.status.success(), "Darwin metrics command failed");
    let payload = std::str::from_utf8(&output.stdout).expect("UTF-8 Darwin metrics");
    let counters = darwin_counters(payload).expect("parse native Darwin counters");
    assert!(counters.total_memory > 0);
    assert!(counters.available_memory <= counters.total_memory);
    assert!(counters.cores > 0);
    assert!(counters
        .cpu_percent
        .is_some_and(|cpu| (0.0..=100.0).contains(&cpu)));
    assert!(
        !counters.interfaces.is_empty(),
        "expected a non-loopback interface on the CI runner"
    );
}
