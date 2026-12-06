mod common;

fn main() {
    common::run_harness("gpui_monitoring_harness", |cx, ledger| {
        assert_eq!(ledger.mode, common::HarnessMode::Graphical);
        ledger.start_case("wizard_monitoring_keyboard_and_persistence");
        shellumi_app::verify_monitoring_wizard(cx);
        ledger.pass_case("wizard_monitoring_keyboard_and_persistence");
        ledger.start_case("host_logo_heartbeat_paint");
        shellumi_app::verify_host_logo_heartbeat(cx);
        ledger.pass_case("host_logo_heartbeat_paint");
        ledger.mark_assertions_completed(2);
        ledger.mark_cleanup_completed();
        ledger.mark_quit_requested();
    });
}
