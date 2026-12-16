mod common;

fn main() {
    common::run_harness_with_app_updates("gpui_monitoring_harness", |cx, ledger| {
        assert_eq!(ledger.mode, common::HarnessMode::Graphical);
        cx.update(|cx| {
            ledger.start_case("wizard_monitoring_keyboard_and_persistence");
            shellumi_app::verify_monitoring_wizard(cx);
            ledger.pass_case("wizard_monitoring_keyboard_and_persistence");
            ledger.start_case("host_logo_heartbeat_paint");
            shellumi_app::verify_host_logo_heartbeat(cx);
            ledger.pass_case("host_logo_heartbeat_paint");
            ledger.start_case("host_grid_labels_keep_text");
            shellumi_app::verify_host_grid_labels(cx);
            ledger.pass_case("host_grid_labels_keep_text");
            ledger.start_case("terminal_resource_line_graphs");
            shellumi_app::verify_terminal_resource_line_graphs(cx);
            ledger.pass_case("terminal_resource_line_graphs");
            ledger.start_case("inventory_toolbar_aligns_and_wraps");
            shellumi_app::verify_inventory_toolbar_layout(cx);
            ledger.pass_case("inventory_toolbar_aligns_and_wraps");
            ledger.start_case("command_palette_reopens_after_escape");
            shellumi_app::verify_command_palette_keyboard(cx);
            ledger.pass_case("command_palette_reopens_after_escape");
            ledger.start_case("session_logs_inventory_replay_returns_to_list");
            shellumi_app::verify_session_logs_inventory(cx);
            ledger.pass_case("session_logs_inventory_replay_returns_to_list");
            ledger.start_case("new_identity_ssh_key_review_preserves_draft");
            shellumi_app::verify_new_identity_ssh_key_review(cx);
            ledger.pass_case("new_identity_ssh_key_review_preserves_draft");
            ledger.start_case("discovery_connect_headings_and_disabled_otp");
            shellumi_app::verify_discovery_connect_layout(cx);
            ledger.pass_case("discovery_connect_headings_and_disabled_otp");
            ledger.start_case("managed_discovery_preview_uses_vault_scope");
            shellumi_app::verify_managed_discovery_panel(cx);
            ledger.pass_case("managed_discovery_preview_uses_vault_scope");
            ledger.start_case("winrm_tab_returns_and_revokes_credentials");
            shellumi_app::verify_winrm_tab_lifecycle(cx);
            ledger.pass_case("winrm_tab_returns_and_revokes_credentials");
        })
        .expect("foreground graphical checks");
        ledger.start_case("compact_terminal_reclaims_idle_footer");
        cx.update(shellumi_app::verify_compact_terminal_layout)
            .expect("foreground compact terminal check");
        ledger.pass_case("compact_terminal_reclaims_idle_footer");
        ledger.start_case("workspace_nested_dividers_drag_and_capture");
        cx.update(shellumi_app::verify_workspace_divider_drag)
            .expect("foreground workspace divider check");
        ledger.pass_case("workspace_nested_dividers_drag_and_capture");
        ledger.start_case("inventory_editors_guard_content_changes_only");
        shellumi_app::verify_inventory_editor_discard(cx);
        ledger.pass_case("inventory_editors_guard_content_changes_only");
        ledger.start_case("modal_backdrop_blocks_full_viewport");
        cx.update(shellumi_app::verify_alert_blocks_underlying_clicks)
            .expect("foreground modal pointer checks");
        ledger.pass_case("modal_backdrop_blocks_full_viewport");
        ledger.mark_assertions_completed(15);
        ledger.mark_cleanup_completed();
        ledger.mark_quit_requested();
    });
}
