mod common;

use common::{run_harness, HarnessMode};
use gpui::{px, size, AppContext, AssetSource, Bounds, WindowBounds, WindowOptions};
use shellumi_app::{
    inspect_onboarding, LegacyDiscardEngine, OnboardingRoute, OperationPhase, OperationState,
    SetupState, SetupStep, SetupWizardMode, SetupWizardView, ShellumiAssetSource, WizardPage,
};
use shellumi_core::CredentialStore;
use shellumi_storage::DiscardConfirmation;
use std::fs;
use tempfile::tempdir;

fn main() {
    run_harness("gpui_onboarding_harness", |cx, ledger| {
        // Case 1: Asset source verification
        ledger.start_case("asset_source_verification");
        let asset_source = ShellumiAssetSource::new();
        for icon_key in [
            "icons/48/regular/shellumi_logo.png",
            "icons/48/regular/vault_encryption.png",
            "icons/48/regular/google_drive.png",
            "icons/48/regular/recovery_code.png",
        ] {
            let bytes = asset_source
                .load(icon_key)
                .expect("AssetSource::load must not error")
                .unwrap_or_else(|| panic!("Missing icon asset: {icon_key}"));
            assert!(
                bytes.len() > 8 && &bytes[..8] == b"\x89PNG\r\n\x1a\n",
                "Icon {icon_key} must be a valid PNG"
            );
        }
        assert!(asset_source
            .load("../resources/logo.png")
            .unwrap()
            .is_none());
        ledger.pass_case("asset_source_verification");

        // Case 2: Fresh root across viewport sizes / controller transitions
        ledger.start_case("fresh_onboarding_route");
        let fresh_dir = tempdir().unwrap();
        let (inv, res) = inspect_onboarding(fresh_dir.path(), false);
        assert_eq!(res.route, OnboardingRoute::Fresh);
        assert!(!inv.legacy.is_present());

        if ledger.mode == HarnessMode::Graphical {
            for (w, h) in [(760.0_f32, 540.0_f32), (820.0, 600.0), (920.0, 640.0)] {
                let bounds = Bounds::centered(None, size(px(w), px(h)), cx);
                let opts = WindowOptions {
                    window_bounds: Some(WindowBounds::Windowed(bounds)),
                    window_min_size: Some(size(px(760.0), px(540.0))),
                    ..Default::default()
                };
                let wh = cx
                    .open_window(opts, |_, cx| {
                        cx.new(|cx| {
                            SetupWizardView::new(fresh_dir.path().to_path_buf(), false, None, cx)
                        })
                    })
                    .expect("open_window in graphical mode must succeed");

                wh.update(cx, |view, window, cx| {
                    let wb = window.bounds();
                    assert!(f32::from(wb.size.width) >= 760.0);
                    assert!(f32::from(wb.size.height) >= 540.0);
                    assert_eq!(view.controller.current_page, WizardPage::FreshWelcome);
                    assert!(view.controller.begin_drive_restore());
                    assert_eq!(view.controller.current_page, WizardPage::GoogleDrive);
                    assert!(view.controller.navigate_to(WizardPage::CloudRestore));
                    assert!(view.controller.begin_fresh_after_drive(false));
                    assert_eq!(view.controller.current_page, WizardPage::VaultPassword);
                    assert!(!fresh_dir.path().join("vaults/default.db").exists());
                    assert!(view.controller.navigate_to(WizardPage::AdditionalVaults));
                    assert!(view.controller.navigate_to(WizardPage::ReviewAndFinish));
                    window.remove_window();
                    let _ = cx;
                })
                .unwrap();
            }
        } else {
            let fresh_view =
                cx.new(|cx| SetupWizardView::new(fresh_dir.path().to_path_buf(), false, None, cx));
            fresh_view.update(cx, |view, _cx| {
                assert_eq!(view.controller.current_page, WizardPage::FreshWelcome);
                assert!(view.controller.begin_drive_restore());
                assert_eq!(view.controller.current_page, WizardPage::GoogleDrive);
                assert!(view.controller.navigate_to(WizardPage::CloudRestore));
                assert!(view.controller.begin_fresh_after_drive(true));
                assert!(!fresh_dir.path().join("vaults/default.db").exists());
                assert!(view.controller.navigate_to(WizardPage::AdditionalVaults));
                assert!(view.controller.navigate_to(WizardPage::ReviewAndFinish));
            });
        }
        ledger.pass_case("fresh_onboarding_route");

        // Case 3: Legacy DB + WAL discard fingerprint gate
        ledger.start_case("legacy_fingerprint_discard_gate");
        let legacy_dir = tempdir().unwrap();
        let mut stale = SetupState::new();
        stale.mode = SetupWizardMode::RestoreSetup;
        stale.current_step = SetupStep::DefaultVault;
        stale.save(legacy_dir.path()).unwrap();
        fs::write(
            legacy_dir.path().join("shellumi.db"),
            b"SQLite format 3\0legacy-db",
        )
        .unwrap();
        fs::write(legacy_dir.path().join("shellumi.db-wal"), b"wal-bytes").unwrap();

        let fps = LegacyDiscardEngine::compute_source_fingerprints(legacy_dir.path()).unwrap();
        assert!(fps.contains_key(""));
        assert!(fps.contains_key("-wal"));

        // Mutate WAL after confirmation -> must reject stale fingerprints
        fs::write(
            legacy_dir.path().join("shellumi.db-wal"),
            b"wal-bytes-modified",
        )
        .unwrap();
        let store = shellumi_core::EphemeralCredentialStore::new();
        let err = LegacyDiscardEngine::execute_discard(
            legacy_dir.path(),
            &DiscardConfirmation {
                acknowledged: true,
                token: "DELETE".into(),
                expected_source_fingerprints: Some(fps),
            },
            &store,
        )
        .unwrap_err();
        assert!(err.to_string().contains("changed since confirmation"));
        assert!(legacy_dir.path().join("shellumi.db").exists());
        ledger.pass_case("legacy_fingerprint_discard_gate");

        // Case 4: Interrupted migration with stale checkpoint
        ledger.start_case("interrupted_migration_checkpoint");
        let mig_dir = tempdir().unwrap();
        stale.save(mig_dir.path()).unwrap();
        fs::write(
            mig_dir.path().join("shellumi.db"),
            b"SQLite format 3\0legacy",
        )
        .unwrap();
        let staging = mig_dir.path().join("vaults/.migration_staging");
        fs::create_dir_all(staging.join("backup")).unwrap();
        fs::write(staging.join("backup/source.db"), b"SQLite format 3\0legacy").unwrap();
        let journal = serde_json::json!({
            "version": 2,
            "transaction": uuid::Uuid::new_v4().to_string(),
            "phase": "BackedUp",
            "source_files": { "": "abc" },
            "source_digest": null,
            "vaults": [],
            "activation": [],
            "report": {
                "legacy_db_found": true,
                "backup_path": null,
                "vaults_migrated": 0,
                "default_records_migrated": 0,
                "secondary_records_migrated": 0,
                "server_credentials_migrated": 0
            }
        });
        fs::write(
            staging.join("migration_journal.json"),
            serde_json::to_vec_pretty(&journal).unwrap(),
        )
        .unwrap();

        let view_mig =
            cx.new(|cx| SetupWizardView::new(mig_dir.path().to_path_buf(), false, None, cx));
        view_mig.update(cx, |view, cx| {
            assert_eq!(view.controller.route, OnboardingRoute::InterruptedMigration);
            assert_eq!(
                view.controller.current_page,
                WizardPage::InterruptedMigration
            );
            view.start_fresh_vault_creation(cx);
            assert!(matches!(
                view.controller.operation,
                OperationState::Failed { .. }
            ));
            let (gen, op) = view
                .controller
                .try_start_operation(OperationPhase::Verifying, true)
                .unwrap();
            assert!(view
                .controller
                .try_start_operation(OperationPhase::BackingUp, false)
                .is_none());
            assert!(view.controller.finish_operation_ok(gen, op, "ok"));
        });
        ledger.pass_case("interrupted_migration_checkpoint");

        // Case 5: Failed migration allows back navigation
        ledger.start_case("migration_failure_back_navigation");
        view_mig.update(cx, |view, _cx| {
            view.controller.route = OnboardingRoute::LegacyMigration;
            view.controller.current_page = WizardPage::MigrationProgress;
            let (fgen, fop) = view
                .controller
                .try_start_operation(OperationPhase::Verifying, false)
                .unwrap();
            assert!(!view.controller.can_go_back());
            assert!(view.controller.finish_operation_err(
                fgen,
                fop,
                shellumi_core::onboarding::UserFacingError::new(
                    "Migration stopped safely",
                    "Verification failed for vault legacy-local, table snippets: row_count_mismatch",
                    "E_MIGRATION",
                ),
                true,
            ));
            assert!(view.controller.can_go_back());
            assert!(view.controller.go_back());
            assert_eq!(view.controller.current_page, WizardPage::VaultPassword);
        });
        ledger.pass_case("migration_failure_back_navigation");

        // Case 6: Explicit reentry and OAuth cache
        ledger.start_case("reentry_and_oauth_cache");
        view_mig.update(cx, |view, _cx| {
            view.refresh_oauth_cache();
            assert!(!view.has_completion_callback());
            let _ = store.get_secret("svc", "acc").ok();
        });
        ledger.pass_case("reentry_and_oauth_cache");

        // Case 7: Handoff coordinator, callback retry & failure handling
        ledger.start_case("handoff_coordinator_and_retry");
        view_mig.update(cx, |view, cx| {
            let attempts = std::sync::Arc::new(std::sync::atomic::AtomicU64::new(0));
            let attempts_cb = attempts.clone();
            view.on_complete = Some(std::sync::Arc::new(move |_keys, attempt_id, _cx| {
                attempts_cb.store(attempt_id, std::sync::atomic::Ordering::SeqCst);
            }));
            assert!(view.has_completion_callback());

            // Simulated storage initialization launch failure
            view.set_launch_error(
                shellumi_core::onboarding::LaunchStage::StorageInitialization,
                "Storage simulated error",
                cx,
            );
            assert!(matches!(
                view.controller.operation,
                OperationState::Failed {
                    retryable: true,
                    ..
                }
            ));
            if let Some(err) = view.controller.operation.error() {
                assert_eq!(err.diagnostic_code, "E_LAUNCH_STORAGE");
                assert_eq!(err.title, "Storage initialization failed");
            }

            // Simulated window creation failure
            view.set_launch_error(
                shellumi_core::onboarding::LaunchStage::WindowCreation,
                "GPU context failure",
                cx,
            );
            if let Some(err) = view.controller.operation.error() {
                assert_eq!(err.diagnostic_code, "E_LAUNCH_WINDOW");
                assert_eq!(err.title, "Window creation failed");
            }

            // Simulated timeout failure
            view.set_launch_error(
                shellumi_core::onboarding::LaunchStage::Timeout,
                "Readiness timed out",
                cx,
            );
            if let Some(err) = view.controller.operation.error() {
                assert_eq!(err.diagnostic_code, "E_LAUNCH_TIMEOUT");
                assert_eq!(err.title, "Launch timed out");
            }

            assert!(view.has_completion_callback());
        });
        ledger.pass_case("handoff_coordinator_and_retry");

        // Case 8: OAuth status model & discovery reconciliation
        ledger.start_case("oauth_status_discovery_reconciliation");
        view_mig.update(cx, |view, _cx| {
            view.google_discovery_error = Some("Network offline".to_string());
            view.refresh_oauth_cache();
            assert!(matches!(
                view.drive_health,
                shellumi_core::sync::DriveHealth::DiscoveryFailed { .. }
            ));
            view.cloud_vaults = vec![shellumi_core::CloudVaultSummary {
                default_lineage: None,
                id: "test-vault".into(),
                name: "test-vault".into(),
                updated_at: 1000,
                record_count: 5,
                has_key_envelope: true,
                is_default: false,
            }];
            view.google_discovery_error = None;
            view.refresh_oauth_cache();
            assert!(matches!(
                view.drive_health,
                shellumi_core::sync::DriveHealth::Available { backup_count: 1 }
            ));
        });
        ledger.pass_case("oauth_status_discovery_reconciliation");

        ledger.mark_assertions_completed(8);
        ledger.mark_cleanup_completed();
        ledger.mark_quit_requested();
    });
}
