//! Native acceptance, compiled only for the opt-in GPUI harness.
use super::*;
use gpui::{size, App, AppContext, Bounds, Keystroke, WindowBounds, WindowOptions};

/// Exercise the actual keyboard-focusable switches and setup preference writer against an empty test root.
pub fn verify_monitoring_wizard(cx: &mut App) {
    let root = tempfile::tempdir().unwrap();
    let handle = cx
        .open_window(
            WindowOptions {
                window_bounds: Some(WindowBounds::Windowed(Bounds::centered(
                    None,
                    size(px(800.0), px(680.0)),
                    cx,
                ))),
                ..Default::default()
            },
            |_, cx| cx.new(|cx| SetupWizardView::new(root.path().to_path_buf(), false, None, cx)),
        )
        .unwrap();
    let device_path = handle
        .update(cx, |view, _, cx| {
            for page in [
                WizardPage::VaultPassword,
                WizardPage::GoogleDrive,
                WizardPage::CloudRestore,
                WizardPage::AdditionalVaults,
                WizardPage::Appearance,
            ] {
                assert!(
                    view.controller.navigate_to(page),
                    "failed to navigate to {page:?}"
                );
            }
            let database = view.device_preferences_db.clone();
            let prefs = load_device_preferences(database.to_str().unwrap()).unwrap();
            let initial = Choices {
                scheme: AppScheme::System,
                terminal: prefs.terminal_theme,
                legacy_ssh: prefs.allow_legacy_ssh_algorithms,
                terminal_resources: prefs.terminal_resources_enabled,
                host_reachability: prefs.host_reachability_enabled,
                host_logo_detection: prefs.host_logo_detection_enabled,
            };
            assert!(
                !initial.terminal_resources
                    && !initial.host_reachability
                    && !initial.host_logo_detection
            );
            view.appearance = AppearanceState::Ready {
                initial,
                draft: initial,
            };
            cx.notify();
            database
        })
        .unwrap();
    let mut expected = [None; 3];
    for index in [0, 2, 1, 2] {
        let focus = handle
            .update(cx, |view, _, _| view.monitoring_focus[index].clone())
            .unwrap();
        cx.update_window(handle.into(), |_, window, cx| {
            window.draw(cx).clear();
            window.focus(&focus);
            window.draw(cx).clear();
            assert!(focus.is_focused(window));
            let _ = window.dispatch_keystroke(Keystroke::parse("space").unwrap(), cx);
        })
        .unwrap();
        expected[index] = if expected[index].is_none() {
            Some(true)
        } else {
            None
        };
        let changes = handle
            .update(cx, |view, _, _| view.setup_appearance_changes())
            .unwrap();
        assert_eq!(
            [
                changes.terminal_resources,
                changes.host_reachability,
                changes.host_logo_detection
            ],
            expected
        );
        assert_eq!(
            load_device_preferences(device_path.to_str().unwrap()).unwrap(),
            shellumi_storage::desktop::Preferences::default()
        );
    }
    let changes = handle
        .update(cx, |view, _, _| view.setup_appearance_changes())
        .unwrap();
    crate::app_appearance::save_setup_appearance(&device_path, changes).unwrap();
    let saved = load_device_preferences(device_path.to_str().unwrap()).unwrap();
    assert!(saved.terminal_resources_enabled && saved.host_reachability_enabled);
    assert!(!saved.host_logo_detection_enabled);
    handle
        .update(cx, |view, window, cx| {
            view.skip_appearance(cx);
            assert_eq!(
                view.setup_appearance_changes(),
                SetupAppearanceChanges::default()
            );
            window.remove_window();
        })
        .unwrap();
}
