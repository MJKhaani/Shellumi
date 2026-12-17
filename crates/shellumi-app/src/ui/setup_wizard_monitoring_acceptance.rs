//! Native acceptance, compiled only for the opt-in GPUI harness.
use super::*;
use gpui::{point, size, App, AppContext, Bounds, Keystroke, WindowBounds, WindowOptions};

/// Exercise the actual keyboard-focusable switches and setup preference writer against an empty test root.
pub fn verify_monitoring_wizard(cx: &mut App) {
    let root = tempfile::tempdir().unwrap();
    let handle = cx
        .open_window(
            WindowOptions {
                window_bounds: Some(WindowBounds::Windowed(Bounds::centered(
                    None,
                    size(px(920.0), px(640.0)),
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
            assert_eq!(view.wizard_preview_scheme(), AppScheme::System);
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
                draft: Choices {
                    terminal: TerminalTheme::SolarizedDark,
                    ..initial
                },
            };
            view.choose_terminal_category(TerminalTheme::SolarizedLight.category(), cx);
            database
        })
        .unwrap();
    let light_index = TerminalTheme::ALL
        .iter()
        .position(|theme| *theme == TerminalTheme::SolarizedLight)
        .unwrap();
    cx.update_window(handle.into(), |_, window, cx| window.draw(cx).clear())
        .unwrap();
    let before = handle
        .update(cx, |view, _, _| {
            view.terminal_choice_bounds.borrow().clone()
        })
        .unwrap();
    assert!(before[light_index].is_some(), "Solarized Light rendered");
    let terminal_focus = handle
        .update(cx, |view, _, _| {
            view.terminal_gallery_focus.themes[light_index].clone()
        })
        .unwrap();
    cx.update_window(handle.into(), |_, window, cx| {
        window.focus(&terminal_focus);
        window.draw(cx).clear();
        assert!(window.dispatch_keystroke(Keystroke::parse("space").unwrap(), cx));
        window.draw(cx).clear();
    })
    .unwrap();
    handle
        .update(cx, |view, _, _| {
            assert_eq!(
                view.setup_appearance_changes().terminal,
                Some(TerminalTheme::SolarizedLight)
            );
            assert_eq!(
                view.terminal_choice_bounds.borrow().clone(),
                before,
                "the choice buttons must not move on selection"
            );
        })
        .unwrap();
    let saved_scheme = AppScheme::current();
    handle
        .update(cx, |view, _, cx| {
            view.preview_wizard_scheme(AppScheme::Midnight, cx);
            assert_eq!(view.wizard_preview_scheme(), AppScheme::Midnight);
            assert_eq!(
                view.setup_appearance_changes().scheme,
                Some(AppScheme::Midnight)
            );
            assert_eq!(AppScheme::current(), saved_scheme);
        })
        .unwrap();
    cx.update_window(handle.into(), |_, window, cx| window.draw(cx).clear())
        .unwrap();
    assert!(!device_path.with_extension("appearance").exists());

    let scroll = handle
        .update(cx, |view, _, cx| {
            view.open_connection_options(cx);
            assert_eq!(view.controller.current_page, WizardPage::ConnectionOptions);
            assert!(!view
                .route_steps()
                .iter()
                .any(|(page, _)| *page == WizardPage::SshKeyReview));
            view.content_scroll.clone()
        })
        .unwrap();
    cx.update_window(handle.into(), |_, window, cx| window.draw(cx).clear())
        .unwrap();
    if scroll.max_offset().height > px(0.0) {
        scroll.set_offset(point(px(0.0), -scroll.max_offset().height));
        cx.update_window(handle.into(), |_, window, cx| window.draw(cx).clear())
            .unwrap();
        assert!(scroll.offset().y < px(0.0));
    }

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
    assert_eq!(saved.terminal_theme, TerminalTheme::SolarizedLight);
    handle
        .update(cx, |view, _, cx| {
            view.reset_connection_options();
            assert_eq!(
                view.setup_appearance_changes(),
                SetupAppearanceChanges {
                    scheme: Some(AppScheme::Midnight),
                    terminal: Some(TerminalTheme::SolarizedLight),
                    ..Default::default()
                },
                "skipping Connection Options leaves Appearance unchanged"
            );
            view.scan_wizard_ssh_keys(cx);
            assert_eq!(view.controller.current_page, WizardPage::ReviewAndFinish);
            cx.notify();
        })
        .unwrap();
    cx.update_window(handle.into(), |_, window, cx| window.draw(cx).clear())
        .unwrap();
    handle
        .update(cx, |view, window, cx| {
            assert_eq!(view.wizard_preview_scheme(), AppScheme::Midnight);
            assert_eq!(
                view.setup_appearance_changes().terminal,
                Some(TerminalTheme::SolarizedLight)
            );
            assert!(view.controller.go_back());
            assert_eq!(view.controller.current_page, WizardPage::ConnectionOptions);
            assert!(view.controller.go_back());
            assert_eq!(view.controller.current_page, WizardPage::Appearance);
            view.skip_appearance(cx);
            assert_eq!(
                view.setup_appearance_changes(),
                SetupAppearanceChanges {
                    scheme: Some(AppScheme::System),
                    ..Default::default()
                }
            );
            window.remove_window();
        })
        .unwrap();
}
