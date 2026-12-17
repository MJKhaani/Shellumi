//! Dedicated native GPUI onboarding window (`SetupWizardView`).
//!
//! Focused, responsive 920x640 (min 760x540) onboarding window using platform-safe
//! chrome insets, typed `IconName` assets, definite column widths, shared design-system
//! controls, and route-specific pages driven by `OnboardingController`.

use crate::actions::setup_wizard_controller::{inspect_onboarding, wizard_window_bounds};
use crate::text_input::TextInput;
use crate::theme::{rgb, MacTheme};
use crate::ui::components::{
    error_notice, inline_notice, notice_card, toggle_switch, AppButton, ButtonSize, ButtonVariant,
    NoticeKind, PasswordField, TextField,
};
use crate::ui::icon::{Icon, IconName};
use crate::ui::window_chrome::{shellumi_titlebar, ChromeMetrics};
use gpui::{
    div, prelude::*, px, rgba, size, AnyElement, App, ClipboardItem, Context, Div, Entity,
    FontWeight, Render, SharedString, Stateful, Styled, Window, WindowBounds, WindowOptions,
};
use shellumi_core::onboarding::{
    InstallationInventory, LegacySourceStatus, OnboardingController, OnboardingRoute,
    OperationState, RouteResolution, WizardPage,
};
use shellumi_core::setup::{SetupVerificationReport, SetupWizardMode};
use shellumi_core::sync::resolve_google_oauth_config;
use shellumi_core::{CloudVaultSummary, VaultKey};
use shellumi_ui::components::form::checkbox_control;
use std::collections::{BTreeMap, HashMap};
use std::path::PathBuf;
use std::sync::atomic::AtomicBool;
use std::sync::Arc;

#[path = "setup_wizard_appearance.rs"]
pub(crate) mod appearance;
use appearance::AppearanceState;
#[path = "setup_wizard_ssh_review.rs"]
mod ssh_review;
use ssh_review::WizardKeyReview;

pub(crate) type CompletionCallback =
    Arc<dyn Fn(HashMap<String, VaultKey>, u64, &mut App) + Send + Sync + 'static>;
type ClickHandler = Box<dyn Fn(&gpui::ClickEvent, &mut Window, &mut App) + 'static>;

pub struct SetupWizardView {
    pub base_dir: PathBuf,
    pub explicit_reentry: bool,
    pub inventory: InstallationInventory,
    pub resolution: RouteResolution,
    pub controller: OnboardingController,
    pub(crate) active_vault_keys: HashMap<String, VaultKey>,
    pub on_complete: Option<CompletionCallback>,
    pub launch_attempt: u64,
    pub auth_status: shellumi_core::sync::AuthorizationStatus,
    pub drive_health: shellumi_core::sync::DriveHealth,

    // Vault creation / migration inputs
    pub(crate) default_password_input: Entity<TextInput>,
    pub(crate) default_password_confirm_input: Entity<TextInput>,
    pub(crate) legacy_password_input: Entity<TextInput>,
    pub(crate) remember_in_keychain: bool,
    pub(crate) default_recovery_code: Option<String>,
    pub(crate) migration_progress_label: String,

    // Existing vault unlock
    pub(crate) existing_unlock_input: Entity<TextInput>,
    pub(crate) unlock_with_recovery_code: bool,

    // Legacy decision & discard confirmation
    pub(crate) legacy_choice_migrate: bool,
    pub(crate) discard_token_entity: Entity<TextInput>,
    pub(crate) discard_backup_path: Option<PathBuf>,
    pub(crate) discard_expected_fingerprints: Option<BTreeMap<String, String>>,

    // Google Drive OAuth & restore
    pub(crate) google_client_id_input: Entity<TextInput>,
    pub(crate) google_client_secret_input: Entity<TextInput>,
    pub(crate) cached_oauth_config: Option<shellumi_core::sync::GoogleOAuthConfig>,
    pub(crate) cached_google_connected: bool,
    pub(crate) show_advanced_oauth: bool,
    pub(crate) google_auth_url: Option<String>,
    pub(crate) browser_launch_warning: Option<String>,
    pub google_discovery_error: Option<String>,
    pub(crate) oauth_cancel_flag: Option<Arc<AtomicBool>>,
    pub cloud_vaults: Vec<CloudVaultSummary>,
    pub(crate) selected_cloud_vault: Option<CloudVaultSummary>,
    pub(crate) cloud_scan_complete: bool,
    pub(crate) drive_default_comparison:
        Option<crate::actions::setup_wizard_controller::DriveDefaultComparison>,
    pub(crate) cloud_upgrade_warning: Option<String>,
    pub(crate) cloud_vault_password_input: Entity<TextInput>,
    pub(crate) cloud_credential_backup_code: Entity<TextInput>,
    pub(crate) sync_default_opt_in: bool,

    // Additional vaults & server enrollment
    pub(crate) additional_tab_server: bool,
    pub(crate) sec_vault_name_input: Entity<TextInput>,
    pub(crate) sec_vault_password_input: Entity<TextInput>,
    pub(crate) sec_vault_password_confirm_input: Entity<TextInput>,
    pub(crate) sec_vault_keychain: bool,
    pub(crate) server_url_input: Entity<TextInput>,
    pub(crate) server_user_input: Entity<TextInput>,
    pub(crate) server_pass_input: Entity<TextInput>,
    pub(crate) server_device_name_input: Entity<TextInput>,

    // Verification report
    pub(crate) verification_report: Option<SetupVerificationReport>,
    pub(crate) device_preferences_db: PathBuf,
    pub(super) interface_animations: bool,
    appearance: AppearanceState,
    initial_app_scheme: shellumi_ui::theme::AppScheme,
    first_run_system: bool,
    theme_preview_revision: usize,
    previous_theme_preview: Option<shellumi_ui::theme::AppScheme>,
    monitoring_focus: [gpui::FocusHandle; 4],
    terminal_gallery_category: Option<shellumi_storage::desktop::TerminalThemeCategory>,
    terminal_gallery_focus: crate::ui::terminal_theme_gallery::GalleryFocus,
    content_scroll_page: Option<WizardPage>,
    content_scroll: gpui::ScrollHandle,
    #[cfg(feature = "monitoring-acceptance")]
    terminal_choice_bounds: crate::ui::terminal_theme_gallery::CardBounds,
    ssh_key_review: WizardKeyReview,
}

impl SetupWizardView {
    pub fn new(
        base_dir: PathBuf,
        explicit_reentry: bool,
        on_complete: Option<CompletionCallback>,
        cx: &mut Context<Self>,
    ) -> Self {
        let (inventory, resolution) = inspect_onboarding(&base_dir, explicit_reentry);
        let controller = OnboardingController::from_resolution(&resolution);
        let first_run_system = matches!(resolution.route, OnboardingRoute::Fresh);
        let initial_app_scheme =
            initial_wizard_scheme(first_run_system, shellumi_ui::theme::AppScheme::current());

        let default_password_input =
            cx.new(|cx| TextInput::new(cx, "", "Enter a strong password").masked());
        let default_password_confirm_input =
            cx.new(|cx| TextInput::new(cx, "", "Re-enter password").masked());
        let legacy_password_input =
            cx.new(|cx| TextInput::new(cx, "", "Existing legacy password").masked());
        let existing_unlock_input =
            cx.new(|cx| TextInput::new(cx, "", "Enter vault password").masked());
        let discard_token_entity = cx.new(|cx| TextInput::new(cx, "", "Type DELETE to confirm"));

        let google_client_id_input = cx.new(|cx| TextInput::new(cx, "", "Google OAuth Client ID"));
        let google_client_secret_input =
            cx.new(|cx| TextInput::new(cx, "", "Google OAuth Client Secret (optional)").masked());
        let cloud_vault_password_input =
            cx.new(|cx| TextInput::new(cx, "", "Password for selected cloud vault").masked());

        let sec_vault_name_input = cx.new(|cx| TextInput::new(cx, "", "Vault name (e.g. Work)"));
        let sec_vault_password_input =
            cx.new(|cx| TextInput::new(cx, "", "Secondary vault password").masked());
        let sec_vault_password_confirm_input =
            cx.new(|cx| TextInput::new(cx, "", "Confirm secondary password").masked());
        let server_url_input = cx.new(|cx| {
            TextInput::new(
                cx,
                "https://ssh.example.com:8443",
                "https://ssh.example.com:8443",
            )
        });
        let server_user_input = cx.new(|cx| TextInput::new(cx, "", "Username or email"));
        let server_pass_input = cx.new(|cx| TextInput::new(cx, "", "Account password").masked());
        let default_device = std::env::var("USER")
            .map(|u| format!("{u}-desktop"))
            .unwrap_or_else(|_| "Desktop-Client".to_string());
        let server_device_name_input =
            cx.new(|cx| TextInput::new(cx, &default_device, "Friendly device name"));

        cx.observe(&discard_token_entity, |this, entity, cx| {
            this.controller.discard_token_input = entity.read(cx).value().to_string();
            cx.notify();
        })
        .detach();

        let cred_store = shellumi_core::default_credential_store();
        let cached_oauth_config = resolve_google_oauth_config(cred_store.as_ref(), None)
            .ok()
            .flatten();
        let cached_google_connected = matches!(
            shellumi_core::setup::SetupState::load(&base_dir),
            Ok(Some(s)) if s.google_drive_connected
        );

        let device_preferences_db = base_dir.join("vaults/default.db");
        Self {
            base_dir,
            explicit_reentry,
            inventory,
            resolution,
            controller,
            active_vault_keys: HashMap::new(),
            on_complete,
            launch_attempt: 0,
            auth_status: if cached_oauth_config.is_none() {
                shellumi_core::sync::AuthorizationStatus::Unconfigured
            } else if cached_google_connected {
                shellumi_core::sync::AuthorizationStatus::Authorized
            } else {
                shellumi_core::sync::AuthorizationStatus::Disconnected
            },
            drive_health: shellumi_core::sync::DriveHealth::Unknown,
            default_password_input,
            default_password_confirm_input,
            legacy_password_input,
            remember_in_keychain: false,
            default_recovery_code: None,
            migration_progress_label: "Preparing migration…".to_string(),
            existing_unlock_input,
            unlock_with_recovery_code: false,
            legacy_choice_migrate: true,
            discard_token_entity,
            discard_backup_path: None,
            discard_expected_fingerprints: None,
            google_client_id_input,
            google_client_secret_input,
            cached_oauth_config,
            cached_google_connected,
            show_advanced_oauth: false,
            google_auth_url: None,
            browser_launch_warning: None,
            google_discovery_error: None,
            oauth_cancel_flag: None,
            cloud_vaults: Vec::new(),
            selected_cloud_vault: None,
            cloud_scan_complete: false,
            drive_default_comparison: None,
            cloud_upgrade_warning: None,
            cloud_vault_password_input,
            cloud_credential_backup_code: cx
                .new(|cx| TextInput::new(cx, "", "Credential backup code")),
            sync_default_opt_in: false,
            additional_tab_server: false,
            sec_vault_name_input,
            sec_vault_password_input,
            sec_vault_password_confirm_input,
            sec_vault_keychain: false,
            server_url_input,
            server_user_input,
            server_pass_input,
            server_device_name_input,
            verification_report: None,
            device_preferences_db,
            interface_animations: false,
            appearance: AppearanceState::default(),
            initial_app_scheme,
            first_run_system,
            theme_preview_revision: 0,
            previous_theme_preview: None,
            monitoring_focus: std::array::from_fn(|_| cx.focus_handle().tab_stop(true)),
            terminal_gallery_category: None,
            terminal_gallery_focus: crate::ui::terminal_theme_gallery::GalleryFocus::new(cx),
            content_scroll_page: None,
            content_scroll: gpui::ScrollHandle::new(),
            #[cfg(feature = "monitoring-acceptance")]
            terminal_choice_bounds: std::rc::Rc::new(std::cell::RefCell::new(vec![
                None;
                shellumi_storage::desktop::TerminalTheme::ALL.len()
            ])),
            ssh_key_review: WizardKeyReview::default(),
        }
    }

    /// Opens the dedicated SetupWizardView window with responsive bounds and safe chrome.
    pub(crate) fn open_window(
        base_dir: PathBuf,
        device_preferences_db: Option<String>,
        explicit_reentry: bool,
        on_complete: Option<CompletionCallback>,
        cx: &mut App,
    ) -> Option<gpui::WindowHandle<Self>> {
        let bounds = wizard_window_bounds(cx);
        #[cfg(target_os = "macos")]
        let window_decorations = None;
        #[cfg(not(target_os = "macos"))]
        let window_decorations = Some(gpui::WindowDecorations::Server);

        let opts = WindowOptions {
            window_bounds: Some(WindowBounds::Windowed(bounds)),
            window_min_size: Some(size(px(760.0), px(540.0))),
            titlebar: Some(shellumi_titlebar("Shellumi Setup".into())),
            window_decorations,
            app_id: Some("dev.shellumi.app.setup".to_string()),
            ..Default::default()
        };

        cx.open_window(opts, |_window, cx| {
            cx.new(|cx| {
                let mut view = Self::new(base_dir, explicit_reentry, on_complete, cx);
                if let Some(database) = device_preferences_db {
                    view.device_preferences_db = PathBuf::from(database);
                }
                if view.controller.current_page == WizardPage::GoogleDrive
                    && view.cached_google_connected
                    && view.cached_oauth_config.is_some()
                {
                    view.fetch_cloud_vaults(cx);
                }
                let path = view.device_preferences_db.clone();
                let load = cx.background_executor().spawn(async move {
                    let path = path.to_str().ok_or("Invalid device preferences path.")?;
                    crate::app_appearance::load_device_preferences(path)
                });
                cx.spawn(async move |wizard, cx| {
                    let result = load.await;
                    let _ = wizard.update(cx, |wizard, cx| {
                        match result {
                            Ok(preferences) => {
                                wizard.interface_animations = preferences.animations_enabled
                            }
                            Err(_) => {
                                tracing::warn!("Could not load the wizard's motion preference")
                            }
                        }
                        cx.notify();
                    });
                })
                .detach();
                view
            })
        })
        .ok()
    }

    fn route_steps(&self) -> Vec<(WizardPage, &'static str)> {
        let mut steps = match &self.controller.route {
            OnboardingRoute::LegacyMigration => vec![
                (WizardPage::LegacyDecision, "Existing Data"),
                (WizardPage::VaultPassword, "Secure Vault"),
                (WizardPage::RecoveryCode, "Recovery Code"),
                (WizardPage::GoogleDrive, "Google Drive"),
                (WizardPage::AdditionalVaults, "More Vaults"),
                (WizardPage::Appearance, "Appearance"),
                (WizardPage::ConnectionOptions, "Connection Options"),
                (WizardPage::SshKeyReview, "SSH Keys"),
                (WizardPage::ReviewAndFinish, "Finish"),
            ],
            OnboardingRoute::InterruptedMigration => vec![
                (WizardPage::InterruptedMigration, "Resume Migration"),
                (WizardPage::RecoveryCode, "Recovery Code"),
                (WizardPage::GoogleDrive, "Google Drive"),
                (WizardPage::AdditionalVaults, "More Vaults"),
                (WizardPage::Appearance, "Appearance"),
                (WizardPage::ConnectionOptions, "Connection Options"),
                (WizardPage::SshKeyReview, "SSH Keys"),
                (WizardPage::ReviewAndFinish, "Finish"),
            ],
            OnboardingRoute::InterruptedDiscard => vec![
                (WizardPage::InterruptedDiscard, "Resume Removal"),
                (WizardPage::VaultPassword, "Secure Vault"),
                (WizardPage::RecoveryCode, "Recovery Code"),
                (WizardPage::GoogleDrive, "Google Drive"),
                (WizardPage::AdditionalVaults, "More Vaults"),
                (WizardPage::Appearance, "Appearance"),
                (WizardPage::ConnectionOptions, "Connection Options"),
                (WizardPage::SshKeyReview, "SSH Keys"),
                (WizardPage::ReviewAndFinish, "Finish"),
            ],
            OnboardingRoute::InconsistentInstallation { .. } => {
                vec![(WizardPage::InconsistentInstallation, "Diagnostics")]
            }
            OnboardingRoute::ExistingVault
            | OnboardingRoute::CoexistingLegacyAndModern
            | OnboardingRoute::ExplicitReentry => vec![
                (WizardPage::GoogleDrive, "Google Drive"),
                (WizardPage::LocalUnlock, "Unlock Vault"),
                (WizardPage::AdditionalVaults, "More Vaults"),
                (WizardPage::Appearance, "Appearance"),
                (WizardPage::ConnectionOptions, "Connection Options"),
                (WizardPage::SshKeyReview, "SSH Keys"),
                (WizardPage::ReviewAndFinish, "Finish"),
            ],
            _ => {
                if self.controller.mode == SetupWizardMode::RestoreSetup {
                    vec![
                        (WizardPage::FreshWelcome, "Welcome"),
                        (WizardPage::GoogleDrive, "Google Drive"),
                        (WizardPage::CloudRestore, "Restore Backup"),
                        (WizardPage::RecoveryCode, "Recovery Code"),
                        (WizardPage::AdditionalVaults, "More Vaults"),
                        (WizardPage::Appearance, "Appearance"),
                        (WizardPage::ConnectionOptions, "Connection Options"),
                        (WizardPage::SshKeyReview, "SSH Keys"),
                        (WizardPage::ReviewAndFinish, "Finish"),
                    ]
                } else {
                    vec![
                        (WizardPage::FreshWelcome, "Welcome"),
                        (WizardPage::GoogleDrive, "Google Drive"),
                        (WizardPage::VaultPassword, "Secure Vault"),
                        (WizardPage::RecoveryCode, "Recovery Code"),
                        (WizardPage::AdditionalVaults, "More Vaults"),
                        (WizardPage::Appearance, "Appearance"),
                        (WizardPage::ConnectionOptions, "Connection Options"),
                        (WizardPage::SshKeyReview, "SSH Keys"),
                        (WizardPage::ReviewAndFinish, "Finish"),
                    ]
                }
            }
        };
        if !self.ssh_review_has_undecided_keys()
            && self.controller.current_page != WizardPage::SshKeyReview
        {
            steps.retain(|(page, _)| *page != WizardPage::SshKeyReview);
        }
        steps
    }

    fn render_sidebar(&self, steps: &[(WizardPage, &'static str)]) -> Stateful<Div> {
        let active_step_page = match self.controller.current_page {
            WizardPage::MigrationProgress => {
                if steps.iter().any(|(p, _)| *p == WizardPage::VaultPassword) {
                    WizardPage::VaultPassword
                } else {
                    WizardPage::InterruptedMigration
                }
            }
            other => other,
        };
        let current_idx = steps
            .iter()
            .position(|(p, _)| *p == active_step_page)
            .unwrap_or(0);

        let mut list = div().w_full().flex().flex_col().gap_2();
        for (idx, (_, label)) in steps.iter().enumerate() {
            let is_current = idx == current_idx;
            let is_done = idx < current_idx;
            let marker = if is_done {
                "✓"
            } else if is_current {
                "●"
            } else {
                "○"
            };
            let color = if is_current {
                rgb(MacTheme::TEXT_PRIMARY)
            } else if is_done {
                rgb(MacTheme::SUCCESS)
            } else {
                rgb(MacTheme::TEXT_TERTIARY)
            };

            list = list.child(
                div()
                    .w_full()
                    .flex()
                    .items_center()
                    .gap_2()
                    .px_2()
                    .py_1()
                    .rounded_md()
                    .when(is_current, |d| d.bg(rgba(0x0a84ff1a)))
                    .child(div().text_xs().text_color(color).child(marker))
                    .child(
                        div()
                            .flex_1()
                            .min_w_0()
                            .text_xs()
                            .font_weight(if is_current {
                                FontWeight::SEMIBOLD
                            } else {
                                FontWeight::NORMAL
                            })
                            .text_color(color)
                            .child(*label),
                    ),
            );
        }

        div()
            .id("wizard-sidebar")
            .w(px(220.0))
            .flex_shrink_0()
            .h_full()
            .bg(rgb(MacTheme::SIDEBAR_BG))
            .border_r_1()
            .border_color(rgb(MacTheme::SEPARATOR))
            .p_5()
            .flex()
            .flex_col()
            .justify_between()
            .child(
                div()
                    .w_full()
                    .flex()
                    .flex_col()
                    .gap_5()
                    .child(
                        div()
                            .flex()
                            .items_center()
                            .gap_2()
                            .child(Icon::new(IconName::ShellumiLogo).size(28.0))
                            .child(
                                div()
                                    .text_sm()
                                    .font_weight(FontWeight::SEMIBOLD)
                                    .text_color(rgb(MacTheme::TEXT_PRIMARY))
                                    .child("Shellumi Setup"),
                            ),
                    )
                    .child(list),
            )
            .child(
                div()
                    .text_xs()
                    .text_color(rgb(MacTheme::TEXT_TERTIARY))
                    .child("Local-first.\nPrivate by design."),
            )
    }

    fn render_operation_banner(&self, cx: &mut Context<Self>) -> Option<AnyElement> {
        if let Some(warning) = &self.cloud_upgrade_warning {
            if matches!(
                self.controller.current_page,
                WizardPage::RecoveryCode | WizardPage::GoogleDrive
            ) && !self.controller.operation.is_running()
            {
                return Some(
                    notice_card(NoticeKind::Warning, None, warning.clone()).into_any_element(),
                );
            }
        }
        match &self.controller.operation {
            OperationState::Idle => None,
            OperationState::Running {
                phase, can_cancel, ..
            } => Some(
                div()
                    .id("wizard-op-running")
                    .w_full()
                    .min_w_0()
                    .p_3()
                    .rounded_md()
                    .bg(rgba(0x0a84ff14))
                    .border_1()
                    .border_color(rgb(MacTheme::ACCENT_BLUE))
                    .flex()
                    .items_center()
                    .justify_between()
                    .gap_3()
                    .child(
                        div()
                            .flex_1()
                            .min_w_0()
                            .text_xs()
                            .text_color(rgb(MacTheme::TEXT_PRIMARY))
                            .child(phase.to_string()),
                    )
                    .when(*can_cancel, |d| {
                        d.child(
                            AppButton::sized(
                                "wizard-op-cancel",
                                "Cancel",
                                ButtonVariant::Secondary,
                                ButtonSize::Sm,
                            )
                            .on_click(cx.listener(|this, _, _, cx| {
                                this.cancel_active_operation(cx);
                            })),
                        )
                    })
                    .into_any_element(),
            ),
            OperationState::Succeeded { summary, .. } => Some(
                div()
                    .w_full()
                    .min_w_0()
                    .child(notice_card(NoticeKind::Success, None, summary.clone()))
                    .into_any_element(),
            ),
            OperationState::Failed { error, .. } => {
                let diag = self.build_sanitized_diagnostics();
                Some(
                    div()
                        .w_full()
                        .min_w_0()
                        .flex()
                        .flex_col()
                        .gap_2()
                        .child(error_notice(format!("{}: {}", error.title, error.message)))
                        .child(
                            div().flex().items_center().gap_2().child(
                                AppButton::sized(
                                    "wizard-copy-diag",
                                    "Copy Diagnostics",
                                    ButtonVariant::Ghost,
                                    ButtonSize::Sm,
                                )
                                .on_click(cx.listener(
                                    move |_, _, _, cx| {
                                        cx.write_to_clipboard(ClipboardItem::new_string(
                                            diag.clone(),
                                        ));
                                    },
                                )),
                            ),
                        )
                        .into_any_element(),
                )
            }
            OperationState::Cancelled { .. } => Some(
                div()
                    .w_full()
                    .min_w_0()
                    .child(inline_notice(
                        None,
                        "Operation cancelled. No changes were committed.",
                        false,
                    ))
                    .into_any_element(),
            ),
        }
    }

    fn render_page_body(&self, cx: &mut Context<Self>) -> Div {
        match self.controller.current_page {
            WizardPage::FreshWelcome => self.render_fresh_welcome(cx),
            WizardPage::LegacyDecision => self.render_legacy_decision(cx),
            WizardPage::DiscardConfirm => self.render_discard_confirm(cx),
            WizardPage::InterruptedMigration => self.render_interrupted_migration(cx),
            WizardPage::InterruptedDiscard => self.render_interrupted_discard(cx),
            WizardPage::InconsistentInstallation => self.render_inconsistent(cx),
            WizardPage::VaultPassword => self.render_vault_password(cx),
            WizardPage::RecoveryCode => self.render_recovery_code(cx),
            WizardPage::MigrationReview => self.render_legacy_decision(cx),
            WizardPage::MigrationProgress => self.render_migration_progress(),
            WizardPage::LocalUnlock => self.render_local_unlock(cx),
            WizardPage::GoogleDrive => self.render_google_drive(cx),
            WizardPage::CloudRestore => self.render_cloud_restore(cx),
            WizardPage::AdditionalVaults => self.render_additional_vaults(cx),
            WizardPage::Appearance => self.render_appearance_step(cx),
            WizardPage::ConnectionOptions => self.render_connection_options(cx),
            WizardPage::SshKeyReview => self.render_ssh_key_review(cx),
            WizardPage::ReviewAndFinish => self.render_review_and_finish(cx),
        }
    }

    fn render_fresh_welcome(&self, _cx: &mut Context<Self>) -> Div {
        div()
            .w_full()
            .min_w_0()
            .flex()
            .flex_col()
            .gap_4()
            .child(
                div()
                    .w_full()
                    .text_2xl()
                    .font_weight(FontWeight::SEMIBOLD)
                    .text_color(rgb(MacTheme::TEXT_PRIMARY))
                    .child("Welcome to Shellumi"),
            )
            .child(
                div()
                    .w_full()
                    .text_sm()
                    .text_color(rgb(MacTheme::TEXT_SECONDARY))
                    .child("Your SSH hosts, credentials, and infrastructure stay encrypted locally on your device. No account is required."),
            )
            .child(
                div().text_sm().text_color(rgb(MacTheme::TEXT_SECONDARY)).child(
                    "Check Google Drive for an existing backup before choosing a new vault password, or start offline. Checking for backups won’t change them.",
                ),
            )
    }

    fn legacy_summary_text(&self) -> (String, String, usize, u64) {
        match &self.inventory.legacy {
            LegacySourceStatus::Present {
                path,
                size_bytes,
                sidecars,
                ..
            } => {
                let sidecar_bytes: u64 = sidecars.iter().map(|s| s.size_bytes).sum();
                let total_bytes = size_bytes.saturating_add(sidecar_bytes);
                let total_kb = (total_bytes / 1024).max(1);
                (
                    path.display().to_string(),
                    format!("{total_kb} KB total ({} sidecar file(s))", sidecars.len()),
                    sidecars.len(),
                    total_bytes,
                )
            }
            _ => ("shellumi.db".to_string(), "Unknown size".to_string(), 0, 0),
        }
    }

    fn render_legacy_decision(&self, cx: &mut Context<Self>) -> Div {
        let (path_str, size_desc, _, _) = self.legacy_summary_text();
        let path_for_copy = path_str.clone();

        div()
            .w_full()
            .min_w_0()
            .flex()
            .flex_col()
            .gap_4()
            .child(
                div()
                    .w_full()
                    .flex()
                    .items_center()
                    .gap_3()
                    .child(
                        div()
                            .flex_shrink_0()
                            .child(Icon::new(IconName::VaultEncryption).size(36.0)),
                    )
                    .child(
                        div()
                            .flex_1()
                            .min_w_0()
                            .text_2xl()
                            .font_weight(FontWeight::SEMIBOLD)
                            .text_color(rgb(MacTheme::TEXT_PRIMARY))
                            .child("Welcome back"),
                    ),
            )
            .child(
                div()
                    .w_full()
                    .text_sm()
                    .text_color(rgb(MacTheme::TEXT_SECONDARY))
                    .child("We found an existing local database from an earlier version of Shellumi. Choose how to proceed:"),
            )
            .child(
                div()
                    .w_full()
                    .min_w_0()
                    .p_3()
                    .rounded_md()
                    .bg(rgb(MacTheme::WINDOW_BG))
                    .border_1()
                    .border_color(rgb(MacTheme::SEPARATOR))
                    .flex()
                    .flex_col()
                    .gap_1()
                    .child(
                        div()
                            .w_full()
                            .text_xs()
                            .font_weight(FontWeight::MEDIUM)
                            .text_color(rgb(MacTheme::TEXT_PRIMARY))
                            .child(format!("shellumi.db — {size_desc}")),
                    )
                    .child(
                        div()
                            .w_full()
                            .flex()
                            .items_center()
                            .justify_between()
                            .gap_2()
                            .child(
                                div()
                                    .flex_1()
                                    .min_w_0()
                                    .text_xs()
                                    .text_color(rgb(MacTheme::TEXT_TERTIARY))
                                    .child(path_str),
                            )
                            .child(
                                AppButton::sized(
                                    "legacy-copy-path",
                                    "Copy Path",
                                    ButtonVariant::Ghost,
                                    ButtonSize::Sm,
                                )
                                .on_click(cx.listener(move |_, _, _, cx| {
                                    cx.write_to_clipboard(ClipboardItem::new_string(
                                        path_for_copy.clone(),
                                    ));
                                })),
                            ),
                    ),
            )
            .child(self.choice_card(
                "legacy-choice-migrate",
                "Migrate existing data (Recommended)",
                "Preserve the original database and migrate hosts, credentials, and settings into encrypted vaults.",
                self.legacy_choice_migrate,
                cx.listener(|this, _, _, cx| {
                    this.legacy_choice_migrate = true;
                    cx.notify();
                }),
            ))
            .child(self.choice_card(
                "legacy-choice-discard",
                "Start fresh — remove existing database",
                "Permanently remove the old local database and its sidecars, then create a new empty encrypted vault.",
                !self.legacy_choice_migrate,
                cx.listener(|this, _, _, cx| {
                    this.legacy_choice_migrate = false;
                    cx.notify();
                }),
            ))
    }

    fn render_discard_confirm(&self, cx: &mut Context<Self>) -> Div {
        let (path_str, size_desc, _, total_bytes) = self.legacy_summary_text();
        let can_remove = self.controller.can_confirm_legacy_discard();

        div()
            .w_full()
            .min_w_0()
            .flex()
            .flex_col()
            .gap_3()
            .child(
                div()
                    .w_full()
                    .text_xl()
                    .font_weight(FontWeight::SEMIBOLD)
                    .text_color(rgb(MacTheme::DANGER))
                    .child("Remove existing database and start fresh?"),
            )
            .child(
                div()
                    .w_full()
                    .text_xs()
                    .text_color(rgb(MacTheme::TEXT_SECONDARY))
                    .child("Shellumi found data from an earlier installation. Continuing will permanently remove the existing local database and its related local database files. Your saved hosts, credentials, groups, snippets and any other data stored only in this database will no longer be available. This action cannot be undone by Shellumi after deletion completes."),
            )
            .child(
                div()
                    .w_full()
                    .text_xs()
                    .text_color(rgb(MacTheme::TEXT_SECONDARY))
                    .child("We recommend creating a backup before continuing. Backups you create, other independent vaults, and Google Drive backups are not deleted by this operation. Local file removal does not guarantee forensic erasure from SSDs or OS snapshots."),
            )
            .child(
                div()
                    .w_full()
                    .min_w_0()
                    .p_3()
                    .rounded_md()
                    .bg(rgb(MacTheme::WINDOW_BG))
                    .border_1()
                    .border_color(rgb(MacTheme::SEPARATOR))
                    .text_xs()
                    .text_color(rgb(MacTheme::TEXT_SECONDARY))
                    .child(format!(
                        "Target: {path_str}\nTotal size: {total_bytes} bytes ({size_desc})"
                    )),
            )
            .child(
                div()
                    .w_full()
                    .flex()
                    .flex_col()
                    .items_start()
                    .gap_2()
                    .child(
                        AppButton::sized(
                            "discard-backup-btn",
                            "Back up existing data…",
                            ButtonVariant::Secondary,
                            ButtonSize::Md,
                        )
                        .on_click(cx.listener(|this, _, _, cx| {
                            this.start_legacy_backup_picker(cx);
                        })),
                    )
                    .when(!self.controller.discard_backup_completed, |d| {
                        d.child(
                            div().w_full().min_w_0().child(
                                checkbox_control(
                                    "discard-skip-backup",
                                    self.controller.discard_proceed_without_backup,
                                    "Proceed without backup",
                                )
                                .on_click(cx.listener(|this, _, _, cx| {
                                    this.controller.discard_proceed_without_backup =
                                        !this.controller.discard_proceed_without_backup;
                                    cx.notify();
                                })),
                            ),
                        )
                    }),
            )
            .when_some(self.discard_backup_path.as_ref(), |d, bp| {
                d.child(inline_notice(
                    None,
                    format!("Verified backup created at {}", bp.display()),
                    false,
                ))
            })
            .child(
                div().w_full().min_w_0().child(
                    checkbox_control(
                        "discard-ack-checkbox",
                        self.controller.discard_acknowledged,
                        "I understand that my existing local database will be permanently removed.",
                    )
                    .on_click(cx.listener(|this, _, _, cx| {
                        this.controller.discard_acknowledged =
                            !this.controller.discard_acknowledged;
                        cx.notify();
                    })),
                ),
            )
            .child(TextField::new(
                "Type DELETE to confirm permanent removal",
                self.discard_token_entity.clone(),
            ))
            .child(
                div()
                    .w_full()
                    .flex()
                    .items_center()
                    .justify_end()
                    .gap_2()
                    .pt_2()
                    .child(
                        AppButton::new("discard-cancel-btn", "Cancel", ButtonVariant::Secondary)
                            .on_click(cx.listener(|this, _, _, cx| {
                                this.controller.navigate_to(WizardPage::LegacyDecision);
                                cx.notify();
                            })),
                    )
                    .child(if can_remove {
                        AppButton::new(
                            "discard-confirm-btn",
                            "Remove Database & Start Fresh",
                            ButtonVariant::Danger,
                        )
                        .on_click(cx.listener(|this, _, _, cx| {
                            this.start_legacy_discard(cx);
                        }))
                        .into_any_element()
                    } else {
                        AppButton::disabled("Remove Database & Start Fresh", ButtonSize::Md)
                            .into_any_element()
                    }),
            )
    }

    fn render_interrupted_migration(&self, cx: &mut Context<Self>) -> Div {
        let details = self.resolution.diagnostics.join(" • ");
        div()
            .w_full()
            .min_w_0()
            .flex()
            .flex_col()
            .gap_4()
            .child(
                div()
                    .text_2xl()
                    .font_weight(FontWeight::SEMIBOLD)
                    .text_color(rgb(MacTheme::TEXT_PRIMARY))
                    .child("Interrupted Migration Detected"),
            )
            .child(
                div()
                    .text_sm()
                    .text_color(rgb(MacTheme::TEXT_SECONDARY))
                    .child("A previous migration did not finish. Your original database and verified backup remain intact."),
            )
            .child(
                div()
                    .w_full()
                    .p_3()
                    .rounded_md()
                    .bg(rgb(MacTheme::WINDOW_BG))
                    .border_1()
                    .border_color(rgb(MacTheme::SEPARATOR))
                    .text_xs()
                    .text_color(rgb(MacTheme::TEXT_SECONDARY))
                    .child(details),
            )
            .child(
                div()
                    .flex()
                    .items_center()
                    .gap_3()
                    .child(
                        AppButton::new(
                            "mig-resume-btn",
                            "Resume Migration",
                            ButtonVariant::Primary,
                        )
                        .on_click(cx.listener(|this, _, _, cx| {
                            this.controller.navigate_to(WizardPage::VaultPassword);
                            cx.notify();
                        })),
                    )
                    .child(
                        AppButton::new(
                            "mig-rollback-btn",
                            "Roll Back Safely",
                            ButtonVariant::Secondary,
                        )
                        .on_click(cx.listener(|this, _, _, cx| {
                            this.start_rollback_interrupted_migration(cx);
                        })),
                    ),
            )
    }

    fn render_interrupted_discard(&self, cx: &mut Context<Self>) -> Div {
        let details = self.resolution.diagnostics.join(" • ");
        div()
            .w_full()
            .min_w_0()
            .flex()
            .flex_col()
            .gap_4()
            .child(
                div()
                    .text_2xl()
                    .font_weight(FontWeight::SEMIBOLD)
                    .text_color(rgb(MacTheme::TEXT_PRIMARY))
                    .child("Interrupted Database Removal"),
            )
            .child(
                div()
                    .text_sm()
                    .text_color(rgb(MacTheme::TEXT_SECONDARY))
                    .child("A previous legacy database removal was interrupted. Resolve it before creating a new vault."),
            )
            .child(
                div()
                    .w_full()
                    .p_3()
                    .rounded_md()
                    .bg(rgb(MacTheme::WINDOW_BG))
                    .border_1()
                    .border_color(rgb(MacTheme::SEPARATOR))
                    .text_xs()
                    .text_color(rgb(MacTheme::TEXT_SECONDARY))
                    .child(details),
            )
            .child(
                AppButton::new(
                    "discard-resolve-btn",
                    "Resolve Removal Transaction",
                    ButtonVariant::Primary,
                )
                .on_click(cx.listener(|this, _, _, cx| {
                    this.start_resume_or_rollback_discard(cx);
                })),
            )
    }

    fn render_inconsistent(&self, cx: &mut Context<Self>) -> Div {
        let (reason, details) = match &self.controller.route {
            OnboardingRoute::InconsistentInstallation { reason, details } => {
                (reason.clone(), details.join("\n"))
            }
            _ => ("Inconsistent installation state".to_string(), String::new()),
        };
        let diag = self.build_sanitized_diagnostics();

        div()
            .w_full()
            .min_w_0()
            .flex()
            .flex_col()
            .gap_4()
            .child(
                div()
                    .text_2xl()
                    .font_weight(FontWeight::SEMIBOLD)
                    .text_color(rgb(MacTheme::DANGER))
                    .child("Installation Needs Attention"),
            )
            .child(
                div()
                    .text_sm()
                    .text_color(rgb(MacTheme::TEXT_SECONDARY))
                    .child(reason),
            )
            .when(!details.is_empty(), |d| {
                d.child(
                    div()
                        .w_full()
                        .p_3()
                        .rounded_md()
                        .bg(rgb(MacTheme::WINDOW_BG))
                        .border_1()
                        .border_color(rgb(MacTheme::SEPARATOR))
                        .text_xs()
                        .text_color(rgb(MacTheme::TEXT_SECONDARY))
                        .child(details),
                )
            })
            .child(
                div()
                    .flex()
                    .items_center()
                    .gap_2()
                    .child(
                        AppButton::new(
                            "inconsistent-copy-diag",
                            "Copy Diagnostics",
                            ButtonVariant::Secondary,
                        )
                        .on_click(cx.listener(move |_, _, _, cx| {
                            cx.write_to_clipboard(ClipboardItem::new_string(diag.clone()));
                        })),
                    )
                    .child(
                        AppButton::new(
                            "inconsistent-refresh",
                            "Re-scan Directory",
                            ButtonVariant::Primary,
                        )
                        .on_click(cx.listener(|this, _, _, cx| {
                            this.refresh_inventory(cx);
                            let next = OnboardingController::from_resolution(&this.resolution);
                            this.controller.route = next.route;
                            this.controller.current_page = next.current_page;
                            cx.notify();
                        })),
                    ),
            )
    }

    fn render_vault_password(&self, cx: &mut Context<Self>) -> Div {
        let is_migration = matches!(
            self.controller.route,
            OnboardingRoute::LegacyMigration | OnboardingRoute::InterruptedMigration
        );
        let legacy_encrypted = matches!(
            self.inventory.legacy,
            LegacySourceStatus::Present {
                is_encrypted_or_non_sqlite: true,
                ..
            }
        );

        div()
            .w_full()
            .min_w_0()
            .flex()
            .flex_col()
            .gap_4()
            .child(
                div()
                    .text_2xl()
                    .font_weight(FontWeight::SEMIBOLD)
                    .text_color(rgb(MacTheme::TEXT_PRIMARY))
                    .child(if is_migration {
                        "Protect your migrated vault"
                    } else {
                        "Create your vault password"
                    }),
            )
            .child(
                div()
                    .text_sm()
                    .text_color(rgb(MacTheme::TEXT_SECONDARY))
                    .child("Each vault is encrypted with its own independent key."),
            )
            .when(is_migration && legacy_encrypted, |d| {
                d.child(PasswordField::new(
                    "Existing legacy database password",
                    self.legacy_password_input.clone(),
                ))
            })
            .child(
                PasswordField::new("Vault password", self.default_password_input.clone())
                    .required(true)
                    .helper(Some(
                        "Minimum 8 characters with uppercase, lowercase, number, and symbol.",
                    )),
            )
            .child(
                PasswordField::new(
                    "Confirm vault password",
                    self.default_password_confirm_input.clone(),
                )
                .required(true),
            )
            .child(
                div().w_full().min_w_0().child(
                    toggle_switch(
                        "vault-remember-keychain",
                        self.remember_in_keychain,
                        self.interface_animations,
                        "Remember unlock key in OS Keychain",
                    )
                    .on_click(cx.listener(|this, _, _, cx| {
                        this.remember_in_keychain = !this.remember_in_keychain;
                        cx.notify();
                    })),
                ),
            )
    }

    fn render_recovery_code(&self, cx: &mut Context<Self>) -> Div {
        let maybe_code = self.default_recovery_code.clone();

        div()
            .w_full()
            .min_w_0()
            .flex()
            .flex_col()
            .gap_4()
            .child(
                div()
                    .text_2xl()
                    .font_weight(FontWeight::SEMIBOLD)
                    .text_color(rgb(MacTheme::TEXT_PRIMARY))
                    .child("Save your recovery code"),
            )
            .child(
                div()
                    .text_sm()
                    .text_color(rgb(MacTheme::TEXT_SECONDARY))
                    .child("If you ever forget your vault password, this 8-word recovery code is the only way to regain access to your local vault."),
            )
            .child(
                div()
                    .w_full()
                    .p_4()
                    .rounded_md()
                    .bg(rgb(MacTheme::WINDOW_BG))
                    .border_1()
                    .border_color(rgb(MacTheme::SEPARATOR))
                    .flex()
                    .flex_col()
                    .gap_3()
                    .child(
                        div()
                            .text_sm()
                            .font_weight(FontWeight::SEMIBOLD)
                            .text_color(rgb(MacTheme::TEXT_PRIMARY))
                            .child(
                                maybe_code
                                    .clone()
                                    .unwrap_or_else(|| "Recovery code is already sealed on this vault.".to_string()),
                            ),
                    )
                    .when_some(maybe_code, |d, code_for_copy| {
                        d.child(
                            div().flex().gap_2().child(
                                AppButton::sized(
                                    "recovery-copy-btn",
                                    "Copy Recovery Code",
                                    ButtonVariant::Secondary,
                                    ButtonSize::Sm,
                                )
                                .on_click(cx.listener(move |_, _, _, cx| {
                                    cx.write_to_clipboard(ClipboardItem::new_string(
                                        code_for_copy.clone(),
                                    ));
                                })),
                            ),
                        )
                    }),
            )
            .child(
                div().w_full().min_w_0().child(
                    toggle_switch(
                        "recovery-confirm-toggle",
                        self.controller.recovery_confirmed,
                        false, "I have saved my recovery code in a safe place.",
                    )
                    .on_click(cx.listener(|this, _, _, cx| {
                        this.controller.recovery_confirmed = !this.controller.recovery_confirmed;
                        let confirmed = this.controller.recovery_confirmed;
                        let _ = this.persist_checkpoint(|s| {
                            s.recovery_code_confirmed = confirmed;
                        });
                        cx.notify();
                    })),
                ),
            )
            .when(self.cached_google_connected && matches!(self.controller.route, OnboardingRoute::Fresh | OnboardingRoute::InterruptedRestore | OnboardingRoute::InterruptedCreation), |d| {
                d.child(toggle_switch("google-sync-after-recovery", self.sync_default_opt_in,
                    self.interface_animations, "Keep this vault synchronized with Google Drive")
                    .on_click(cx.listener(|this, _, _, cx| {
                        this.sync_default_opt_in = !this.sync_default_opt_in;
                        cx.notify();
                    })))
            })
    }

    fn render_migration_progress(&self) -> Div {
        let is_failed = matches!(self.controller.operation, OperationState::Failed { .. });
        let heading = if is_failed {
            "Migration could not finish"
        } else {
            "Migrating your data"
        };
        let subtitle = if is_failed {
            "The isolated migration worker stopped before completing. Your original database and verified backup remain intact."
        } else {
            "Shellumi is backing up your legacy database, encrypting your vaults in an isolated worker, and verifying integrity. Your original database remains intact."
        };
        let status_notice = if is_failed {
            let status_detail = match &self.inventory.migration {
                shellumi_core::MigrationInventoryStatus::InProgress {
                    phase,
                    can_rollback,
                    ..
                } => {
                    if *can_rollback {
                        format!(
                            "Staging state: {phase}. You can retry migration, go back to adjust credentials, or roll back safely."
                        )
                    } else {
                        format!(
                            "Staging state: {phase}. You can retry migration or go back to adjust credentials."
                        )
                    }
                }
                _ => "Original legacy database remains untouched. You can retry migration or go back.".to_string(),
            };
            inline_notice(None, status_detail, true)
        } else {
            inline_notice(None, self.migration_progress_label.clone(), false)
        };

        div()
            .w_full()
            .min_w_0()
            .flex()
            .flex_col()
            .gap_4()
            .child(
                div()
                    .w_full()
                    .min_w_0()
                    .text_2xl()
                    .font_weight(FontWeight::SEMIBOLD)
                    .text_color(rgb(MacTheme::TEXT_PRIMARY))
                    .child(heading),
            )
            .child(
                div()
                    .w_full()
                    .min_w_0()
                    .text_sm()
                    .text_color(rgb(MacTheme::TEXT_SECONDARY))
                    .child(subtitle),
            )
            .child(status_notice)
    }

    fn render_local_unlock(&self, cx: &mut Context<Self>) -> Div {
        let coexisting = matches!(
            self.controller.route,
            OnboardingRoute::CoexistingLegacyAndModern
        );
        div()
            .w_full()
            .min_w_0()
            .flex()
            .flex_col()
            .gap_4()
            .child(
                div()
                    .text_2xl()
                    .font_weight(FontWeight::SEMIBOLD)
                    .text_color(rgb(MacTheme::TEXT_PRIMARY))
                    .child("Unlock your Default Vault"),
            )
            .child(
                div()
                    .text_sm()
                    .text_color(rgb(MacTheme::TEXT_SECONDARY))
                    .child(
                    "Choose your unlock method to verify access to your existing encrypted vault.",
                ),
            )
            .child(
                div()
                    .flex()
                    .gap_2()
                    .child(
                        AppButton::sized(
                            "unlock-mode-password",
                            "Password",
                            if !self.unlock_with_recovery_code {
                                ButtonVariant::Primary
                            } else {
                                ButtonVariant::Secondary
                            },
                            ButtonSize::Sm,
                        )
                        .on_click(cx.listener(|this, _, _, cx| {
                            this.unlock_with_recovery_code = false;
                            cx.notify();
                        })),
                    )
                    .child(
                        AppButton::sized(
                            "unlock-mode-recovery",
                            "Recovery Code",
                            if self.unlock_with_recovery_code {
                                ButtonVariant::Primary
                            } else {
                                ButtonVariant::Secondary
                            },
                            ButtonSize::Sm,
                        )
                        .on_click(cx.listener(|this, _, _, cx| {
                            this.unlock_with_recovery_code = true;
                            cx.notify();
                        })),
                    ),
            )
            .child(if coexisting {
                div()
                    .text_sm()
                    .text_color(rgb(MacTheme::TEXT_SECONDARY))
                    .child("An older shellumi.db also exists. Continue only if you want to use the current encrypted vault. The legacy database and its sidecars will be retained untouched; its records will not be merged. Back up both databases before upgrading.")
            } else {
                div()
            })
            .child(PasswordField::new(
                if self.unlock_with_recovery_code {
                    "8-word recovery code"
                } else {
                    "Vault password"
                },
                self.existing_unlock_input.clone(),
            ))
    }

    fn render_google_drive(&self, cx: &mut Context<Self>) -> Div {
        let before_vault = !self.inventory.has_valid_default_vault();
        let configured = self.cached_oauth_config.is_some();
        let connected = self.cached_google_connected;
        let has_inline_override = !self
            .google_client_id_input
            .read(cx)
            .value()
            .trim()
            .is_empty();
        let can_sign_in = configured || has_inline_override;

        div()
            .w_full()
            .min_w_0()
            .flex()
            .flex_col()
            .gap_4()
            .child(
                div()
                    .w_full()
                    .flex()
                    .items_center()
                    .gap_3()
                    .child(
                        div()
                            .flex_shrink_0()
                            .child(Icon::new(IconName::GoogleDrive).size(36.0)),
                    )
                    .child(
                        div()
                            .flex_1()
                            .min_w_0()
                            .text_2xl()
                            .font_weight(FontWeight::SEMIBOLD)
                            .text_color(rgb(MacTheme::TEXT_PRIMARY))
                            .child("Google Drive Backup & Sync"),
                    ),
            )
            .child(
                div()
                    .text_sm()
                    .text_color(rgb(MacTheme::TEXT_SECONDARY))
                    .child("Optional end-to-end encrypted backup in your Google Drive AppData folder. Your vault remains fully functional offline without Google Drive."),
            )
            .when(!configured && !connected, |d| {
                d.child(inline_notice(
                    None,
                    "Google Drive OAuth is not preconfigured in this self-build. You can skip Google Drive or enter a Client ID under Advanced OAuth Configuration.",
                    true,
                ))
            })
            .when_some(self.browser_launch_warning.as_ref(), |d, warn| {
                d.child(inline_notice(
                    None,
                    format!("{warn}. Copy the sign-in link below to complete sign-in in your browser."),
                    true,
                ))
            })
            .when_some(self.google_auth_url.as_ref(), |d, url| {
                let url_copy = url.clone();
                let url_open = url.clone();
                d.child(
                    div()
                        .flex()
                        .items_center()
                        .gap_2()
                        .child(
                            AppButton::sized(
                                "oauth-open-again",
                                "Open browser again",
                                ButtonVariant::Secondary,
                                ButtonSize::Sm,
                            )
                            .on_click(cx.listener(move |_, _, _, _| {
                                let _ = crate::actions::setup_wizard_controller::open_system_browser(&url_open);
                            })),
                        )
                        .child(
                            AppButton::sized(
                                "oauth-copy-link",
                                "Copy sign-in link",
                                ButtonVariant::Ghost,
                                ButtonSize::Sm,
                            )
                            .on_click(cx.listener(move |_, _, _, cx| {
                                cx.write_to_clipboard(ClipboardItem::new_string(url_copy.clone()));
                            })),
                        ),
                )
            })
            .child(
                div()
                    .flex()
                    .items_center()
                    .gap_2()
                    .when(!connected, |d| {
                        let is_waiting = matches!(
                            self.controller.operation,
                            OperationState::Running {
                                phase: shellumi_core::onboarding::OperationPhase::WaitingForGoogleSignIn,
                                ..
                            }
                        );
                        if is_waiting {
                            d.child(inline_notice(
                                None,
                                "Waiting for Google authorization in your browser…",
                                false,
                            ))
                            .child(
                                AppButton::sized(
                                    "google-signin-cancel-btn",
                                    "Cancel Sign-In",
                                    ButtonVariant::Secondary,
                                    ButtonSize::Sm,
                                )
                                .on_click(cx.listener(|this, _, _, cx| {
                                    this.cancel_active_operation(cx);
                                })),
                            )
                        } else if self.controller.operation.is_running() || !can_sign_in {
                            d.child(AppButton::disabled("Sign in with Google", ButtonSize::Md))
                        } else {
                            d.child(
                                AppButton::new(
                                    "google-signin-btn",
                                    "Sign in with Google",
                                    ButtonVariant::Primary,
                                )
                                .on_click(cx.listener(|this, _, _, cx| {
                                    this.start_google_sign_in(cx);
                                })),
                            )
                        }
                    })
                    .when(connected, |d| {
                        let is_disc_err = self.google_discovery_error.is_some();
                        let notice_text = if let Some(ref err) = self.google_discovery_error {
                            if err.contains("SERVICE_DISABLED") || err.contains("accessNotConfigured") {
                                "Google account authorized. Google Drive API is disabled for the configured project. Enable the API in Google Cloud and retry the scan.".to_string()
                            } else {
                                format!("Google Drive connected, but backup scan failed: {}", err.chars().take(120).collect::<String>())
                            }
                        } else if self.cloud_scan_complete {
                            format!("Google Drive connected ({} backup(s) discovered).", self.cloud_vaults.len())
                        } else {
                            "Google Drive connected. Check for backups to continue.".into()
                        };
                        d.child(inline_notice(
                            None,
                            notice_text,
                            is_disc_err,
                        ))
                        .when(is_disc_err, |d2| {
                            d2.child(
                                AppButton::sized(
                                    "google-retry-scan",
                                    "Retry Scan",
                                    ButtonVariant::Secondary,
                                    ButtonSize::Sm,
                                )
                                .on_click(cx.listener(|this, _, _, cx| {
                                    this.fetch_cloud_vaults(cx);
                                })),
                            )
                        })
                        .child(
                            AppButton::sized(
                                "google-disconnect-btn",
                                "Disconnect",
                                ButtonVariant::Secondary,
                                ButtonSize::Sm,
                            )
                            .on_click(cx.listener(|this, _, _, cx| {
                                this.disconnect_google_drive(cx);
                            })),
                        )
                    }),
            )
            .when_some(self.drive_default_comparison, |d, comparison| {
                d.child(notice_card(NoticeKind::Info, None, comparison.message()))
            })
            .when(connected && !before_vault, |d| {
                d.child(
                    div().w_full().min_w_0().child(
                        toggle_switch(
                            "google-sync-opt-in",
                            self.sync_default_opt_in,
                            self.interface_animations, "Enable encrypted Google Drive sync for Default Vault",
                        )
                        .on_click(cx.listener(|this, _, _, cx| {
                            this.sync_default_opt_in = !this.sync_default_opt_in;
                            cx.notify();
                        })),
                    ),
                )
            })
            .child(
                div()
                    .w_full()
                    .flex()
                    .flex_col()
                    .gap_2()
                    .child(
                        AppButton::sized(
                            "oauth-adv-toggle",
                            if self.show_advanced_oauth {
                                "Hide Advanced OAuth Configuration"
                            } else {
                                "Advanced OAuth Configuration"
                            },
                            ButtonVariant::Ghost,
                            ButtonSize::Sm,
                        )
                        .on_click(cx.listener(|this, _, _, cx| {
                            this.show_advanced_oauth = !this.show_advanced_oauth;
                            cx.notify();
                        })),
                    )
                    .when(self.show_advanced_oauth, |d| {
                        d.child(TextField::new(
                            "Google OAuth Client ID",
                            self.google_client_id_input.clone(),
                        ))
                        .child(PasswordField::new(
                            "Google OAuth Client Secret (optional)",
                            self.google_client_secret_input.clone(),
                        ))
                        .child(
                            div()
                                .flex()
                                .items_center()
                                .gap_2()
                                .child(
                                    AppButton::sized(
                                        "oauth-import-json-btn",
                                        "Import OAuth JSON…",
                                        ButtonVariant::Secondary,
                                        ButtonSize::Sm,
                                    )
                                    .on_click(cx.listener(|this, _, _, cx| {
                                        this.import_google_oauth_json(cx);
                                    })),
                                )
                                .child(
                                    AppButton::sized(
                                        "oauth-save-custom-btn",
                                        "Save Custom OAuth",
                                        ButtonVariant::Secondary,
                                        ButtonSize::Sm,
                                    )
                                    .on_click(cx.listener(|this, _, _, cx| {
                                        this.save_custom_google_oauth(cx);
                                    })),
                                ),
                        )
                    }),
            )
    }

    fn render_cloud_restore(&self, cx: &mut Context<Self>) -> Div {
        let installed = self.inventory.has_valid_default_vault();
        let available = || {
            self.cloud_vaults
                .iter()
                .filter(|backup| !installed || !backup.is_default)
        };
        let selected = self
            .selected_cloud_vault
            .as_ref()
            .and_then(|selected| {
                available().find(|backup| {
                    backup.id == selected.id && backup.default_lineage == selected.default_lineage
                })
            })
            .or_else(|| available().find(|backup| backup.is_default))
            .or_else(|| available().next())
            .cloned();
        let mut list = div().w_full().flex().flex_col().gap_2();
        for v in available() {
            let backup = v.clone();
            let is_sel = selected.as_ref().is_some_and(|selected| {
                selected.id == v.id && selected.default_lineage == v.default_lineage
            });
            let route = v
                .default_lineage
                .map(|id| id.to_string())
                .unwrap_or_else(|| v.id.clone());
            let title = v.name.clone();
            let date = if v.updated_at > 0 {
                format!("{} UTC", crate::format_file_timestamp(Some(v.updated_at)))
            } else {
                "Date unavailable".into()
            };
            let desc = if v.has_key_envelope {
                format!("{date} • {} records", v.record_count)
            } else {
                "Backup details could not be verified".into()
            };
            list = list.child(
                div()
                    .id(SharedString::from(format!("cloud-vault-{route}")))
                    .w_full()
                    .p_3()
                    .rounded_md()
                    .bg(if is_sel {
                        rgba(0x0a84ff18)
                    } else {
                        rgb(MacTheme::WINDOW_BG)
                    })
                    .border_1()
                    .border_color(if is_sel {
                        rgb(MacTheme::ACCENT_BLUE)
                    } else {
                        rgb(MacTheme::SEPARATOR)
                    })
                    .cursor_pointer()
                    .on_click(cx.listener(move |this, _, _, cx| {
                        this.selected_cloud_vault = Some(backup.clone());
                        cx.notify();
                    }))
                    .flex()
                    .flex_col()
                    .gap_1()
                    .child(
                        div()
                            .text_sm()
                            .font_weight(FontWeight::SEMIBOLD)
                            .text_color(rgb(MacTheme::TEXT_PRIMARY))
                            .child(title),
                    )
                    .child(
                        div()
                            .text_xs()
                            .text_color(rgb(MacTheme::TEXT_SECONDARY))
                            .child(desc),
                    ),
            );
        }

        div()
            .w_full()
            .min_w_0()
            .flex()
            .flex_col()
            .gap_4()
            .child(
                div()
                    .flex()
                    .items_center()
                    .justify_between()
                    .child(
                        div()
                            .text_2xl()
                            .font_weight(FontWeight::SEMIBOLD)
                            .text_color(rgb(MacTheme::TEXT_PRIMARY))
                            .child("Restore from Google Drive"),
                    )
                    .child(
                        AppButton::sized(
                            "cloud-refresh-btn",
                            "Refresh",
                            ButtonVariant::Secondary,
                            ButtonSize::Sm,
                        )
                        .on_click(cx.listener(|this, _, _, cx| {
                            this.fetch_cloud_vaults(cx);
                        })),
                    ),
            )
            .when(available().next().is_none(), |d| {
                d.child(inline_notice(None, if !self.cloud_scan_complete {
                    "Backup discovery has not completed. Refresh to try again."
                } else if installed {
                    "No additional vault backups were found."
                } else {
                    "No standard sync snapshots were found. You can still restore a credential backup by code."
                }, false))
            })
            .child(list)
            .child(inline_notice(None, "Supported older snapshots are imported into the current vault format. If an upgrade is needed, Shellumi publishes a new revision only after verifying the local restore.", false))
            .when(selected.is_some() || !installed, |d| {
                d.child(PasswordField::new("Vault or backup password", self.cloud_vault_password_input.clone()))
            })
            .when_some(selected, |d, backup| {
                d.child(AppButton::new("cloud-restore-selected-btn", "Restore Selected Vault", ButtonVariant::Primary)
                    .on_click(cx.listener(move |this, _, _, cx| this.restore_selected_cloud_vault(backup.clone(), cx))))
            })
            .when(!installed, |d| {
                d.child(div().flex().flex_col().gap_2()
                    .child("Restore a credential backup")
                    .child(self.cloud_credential_backup_code.clone())
                    .child(AppButton::new("cloud-restore-credentials-btn", "Restore credential backup", ButtonVariant::Secondary)
                        .on_click(cx.listener(|this, _, _, cx| this.restore_cloud_credential_backup(cx)))))
            })
    }

    fn render_additional_vaults(&self, cx: &mut Context<Self>) -> Div {
        div()
            .w_full()
            .min_w_0()
            .flex()
            .flex_col()
            .gap_4()
            .child(
                div()
                    .text_2xl()
                    .font_weight(FontWeight::SEMIBOLD)
                    .text_color(rgb(MacTheme::TEXT_PRIMARY))
                    .child("Additional Vaults (Optional)"),
            )
            .child(
                div()
                    .text_sm()
                    .text_color(rgb(MacTheme::TEXT_SECONDARY))
                    .child("Create an independent local vault or connect to a Shellumi Server."),
            )
            .child(
                div()
                    .flex()
                    .gap_2()
                    .child(
                        AppButton::sized(
                            "add-tab-local",
                            "Create Local Vault",
                            if !self.additional_tab_server {
                                ButtonVariant::Primary
                            } else {
                                ButtonVariant::Secondary
                            },
                            ButtonSize::Sm,
                        )
                        .on_click(cx.listener(|this, _, _, cx| {
                            this.additional_tab_server = false;
                            cx.notify();
                        })),
                    )
                    .child(
                        AppButton::sized(
                            "add-tab-server",
                            "Connect Shellumi Server",
                            if self.additional_tab_server {
                                ButtonVariant::Primary
                            } else {
                                ButtonVariant::Secondary
                            },
                            ButtonSize::Sm,
                        )
                        .on_click(cx.listener(|this, _, _, cx| {
                            this.additional_tab_server = true;
                            cx.notify();
                        })),
                    ),
            )
            .when(!self.additional_tab_server, |d| {
                d.child(TextField::new(
                    "Vault name",
                    self.sec_vault_name_input.clone(),
                ))
                .child(PasswordField::new(
                    "Secondary vault password",
                    self.sec_vault_password_input.clone(),
                ))
                .child(PasswordField::new(
                    "Confirm secondary password",
                    self.sec_vault_password_confirm_input.clone(),
                ))
                .child(
                    AppButton::new(
                        "sec-vault-create-btn",
                        "Create Secondary Vault",
                        ButtonVariant::Secondary,
                    )
                    .on_click(cx.listener(|this, _, _, cx| {
                        this.start_create_secondary_vault(cx);
                    })),
                )
            })
            .when(self.additional_tab_server, |d| {
                d.child(TextField::new("Server URL", self.server_url_input.clone()))
                    .child(TextField::new(
                        "Username or email",
                        self.server_user_input.clone(),
                    ))
                    .child(PasswordField::new(
                        "Password",
                        self.server_pass_input.clone(),
                    ))
                    .child(TextField::new(
                        "Device name",
                        self.server_device_name_input.clone(),
                    ))
                    .child(
                        AppButton::new(
                            "server-connect-btn",
                            "Connect & Enroll Device",
                            ButtonVariant::Secondary,
                        )
                        .on_click(cx.listener(|this, _, _, cx| {
                            this.start_connect_server(cx);
                        })),
                    )
            })
    }

    fn render_review_and_finish(&self, _cx: &mut Context<Self>) -> Div {
        let default_ok = self.inventory.has_valid_default_vault();
        let sync_enabled = self.sync_default_opt_in && self.checkpoint_google_connected();
        let vaults = div()
            .flex()
            .flex_col()
            .gap_2()
            .child(Self::review_row(
                "Default vault",
                if default_ok {
                    "Encrypted and verified"
                } else {
                    "Pending verification"
                },
            ))
            .child(Self::review_row(
                "Recovery code",
                if self.controller.recovery_confirmed {
                    "Confirmed"
                } else {
                    "Not confirmed"
                },
            ))
            .child(Self::review_row(
                "Google Drive sync",
                if sync_enabled {
                    "On for default vault"
                } else {
                    "Off · Local only"
                },
            ))
            .child(Self::review_row(
                "Total vaults",
                self.inventory.vaults.len().to_string(),
            ));

        div()
            .w_full()
            .min_w_0()
            .flex()
            .flex_col()
            .gap_4()
            .child(
                div()
                    .text_2xl()
                    .font_weight(FontWeight::SEMIBOLD)
                    .text_color(rgb(MacTheme::TEXT_PRIMARY))
                    .child(if default_ok {
                        "Ready to launch Shellumi"
                    } else {
                        "Review your setup"
                    }),
            )
            .child(shellumi_ui::theme::card(vaults))
            .child(self.appearance_summary())
            .when_some(self.ssh_review_error(), |page, error| {
                page.child(notice_card(NoticeKind::Warning, None, error))
            })
    }

    fn review_row(label: &'static str, value: impl Into<SharedString>) -> Div {
        div()
            .w_full()
            .min_w_0()
            .flex()
            .flex_wrap()
            .items_center()
            .justify_between()
            .gap_2()
            .child(shellumi_ui::theme::caption(label))
            .child(
                div()
                    .min_w_0()
                    .max_w_full()
                    .text_sm()
                    .font_weight(FontWeight::MEDIUM)
                    .text_color(rgb(MacTheme::TEXT_PRIMARY))
                    .child(value.into()),
            )
    }

    fn choice_card(
        &self,
        id: &'static str,
        title: &'static str,
        desc: &'static str,
        selected: bool,
        on_click: impl Fn(&gpui::ClickEvent, &mut Window, &mut App) + 'static,
    ) -> Stateful<Div> {
        div()
            .id(id)
            .w_full()
            .min_w_0()
            .p_4()
            .rounded_lg()
            .bg(if selected {
                rgba(0x0a84ff18)
            } else {
                rgb(MacTheme::WINDOW_BG)
            })
            .border_1()
            .border_color(if selected {
                rgb(MacTheme::ACCENT_BLUE)
            } else {
                rgb(MacTheme::SEPARATOR)
            })
            .cursor_pointer()
            .hover(|s| s.bg(rgb(MacTheme::SURFACE_HOVER)))
            .on_click(on_click)
            .flex()
            .flex_col()
            .gap_1()
            .child(
                div()
                    .w_full()
                    .text_sm()
                    .font_weight(FontWeight::SEMIBOLD)
                    .text_color(rgb(MacTheme::TEXT_PRIMARY))
                    .child(title),
            )
            .child(
                div()
                    .w_full()
                    .text_xs()
                    .text_color(rgb(MacTheme::TEXT_SECONDARY))
                    .child(desc),
            )
    }

    fn render_footer(&self, cx: &mut Context<Self>) -> Stateful<Div> {
        let is_busy = self.controller.operation.is_running() || self.ssh_review_scanning();
        let can_back = self.controller.can_go_back();

        let btn_or_disabled = |id: &'static str,
                               label: &'static str,
                               variant: ButtonVariant,
                               enabled: bool,
                               on_click: ClickHandler|
         -> AnyElement {
            if enabled {
                AppButton::new(id, label, variant)
                    .on_click(on_click)
                    .into_any_element()
            } else {
                AppButton::disabled(label, ButtonSize::Md).into_any_element()
            }
        };

        let mut right = div().flex().items_center().gap_2();
        match self.controller.current_page {
            WizardPage::FreshWelcome => {
                right = right
                    .child(btn_or_disabled(
                        "wizard-start-offline",
                        "Start fresh offline",
                        ButtonVariant::Secondary,
                        !is_busy,
                        Box::new(cx.listener(|this, _, _, cx| this.start_fresh_after_drive(cx))),
                    ))
                    .child(btn_or_disabled(
                        "wizard-next-btn",
                        "Check Google Drive",
                        ButtonVariant::Primary,
                        !is_busy,
                        Box::new(cx.listener(|this, _, _, cx| this.open_drive_before_vault(cx))),
                    ));
            }
            WizardPage::LegacyDecision | WizardPage::MigrationReview => {
                right = right.child(btn_or_disabled(
                    "wizard-next-btn",
                    "Continue",
                    ButtonVariant::Primary,
                    !is_busy,
                    Box::new(cx.listener(|this, _, _, cx| {
                        if this.legacy_choice_migrate {
                            this.controller.navigate_to(WizardPage::VaultPassword);
                        } else {
                            this.prepare_discard_confirmation(cx);
                            this.controller.navigate_to(WizardPage::DiscardConfirm);
                        }
                        cx.notify();
                    })),
                ));
            }
            WizardPage::VaultPassword => {
                let is_migration = matches!(
                    self.controller.route,
                    OnboardingRoute::LegacyMigration | OnboardingRoute::InterruptedMigration
                );
                right = right.child(btn_or_disabled(
                    "wizard-create-or-migrate-btn",
                    if is_migration {
                        "Migrate Existing Data"
                    } else {
                        "Create Encrypted Vault"
                    },
                    ButtonVariant::Primary,
                    !is_busy,
                    Box::new(cx.listener(move |this, _, _, cx| {
                        if is_migration {
                            this.start_legacy_migration(cx);
                        } else {
                            this.start_fresh_vault_creation(cx);
                        }
                    })),
                ));
            }
            WizardPage::MigrationProgress => {
                if !is_busy && matches!(self.controller.operation, OperationState::Failed { .. }) {
                    let can_rollback = matches!(
                        self.inventory.migration,
                        shellumi_core::MigrationInventoryStatus::InProgress {
                            can_rollback: true,
                            ..
                        }
                    );
                    if can_rollback {
                        right = right.child(btn_or_disabled(
                            "wizard-migration-rollback-btn",
                            "Roll Back Safely",
                            ButtonVariant::Secondary,
                            true,
                            Box::new(cx.listener(|this, _, _, cx| {
                                this.start_rollback_interrupted_migration(cx);
                            })),
                        ));
                    }
                    right = right.child(btn_or_disabled(
                        "wizard-migration-retry-btn",
                        "Retry Migration",
                        ButtonVariant::Primary,
                        true,
                        Box::new(cx.listener(|this, _, _, cx| {
                            this.start_legacy_migration(cx);
                        })),
                    ));
                }
            }
            WizardPage::RecoveryCode => {
                right = right.child(btn_or_disabled(
                    "wizard-recovery-next-btn",
                    "Continue",
                    ButtonVariant::Primary,
                    !is_busy && self.controller.recovery_confirmed,
                    Box::new(cx.listener(|this, _, _, cx| {
                        let next = if matches!(
                            this.controller.route,
                            OnboardingRoute::Fresh
                                | OnboardingRoute::InterruptedRestore
                                | OnboardingRoute::InterruptedCreation
                        ) {
                            WizardPage::AdditionalVaults
                        } else {
                            WizardPage::GoogleDrive
                        };
                        this.controller.navigate_to(next);
                        cx.notify();
                    })),
                ));
            }
            WizardPage::LocalUnlock => {
                right = right.child(btn_or_disabled(
                    "wizard-unlock-btn",
                    if matches!(
                        self.controller.route,
                        OnboardingRoute::CoexistingLegacyAndModern
                    ) {
                        "Unlock & Retain Legacy Data"
                    } else {
                        "Unlock Vault"
                    },
                    ButtonVariant::Primary,
                    !is_busy,
                    Box::new(cx.listener(|this, _, _, cx| {
                        this.start_unlock_existing_vault(cx);
                    })),
                ));
            }
            WizardPage::GoogleDrive if !self.inventory.has_valid_default_vault() => {
                right = right
                    .child(btn_or_disabled(
                        "wizard-start-fresh-keep-cloud",
                        "Start fresh and keep backups",
                        ButtonVariant::Secondary,
                        !is_busy,
                        Box::new(cx.listener(|this, _, _, cx| this.start_fresh_after_drive(cx))),
                    ))
                    .child(btn_or_disabled(
                        "wizard-drive-next",
                        "Review backups",
                        ButtonVariant::Primary,
                        !is_busy && self.cached_google_connected,
                        Box::new(cx.listener(|this, _, _, cx| {
                            if this.cloud_scan_complete {
                                this.controller.navigate_to(WizardPage::CloudRestore);
                                cx.notify();
                            } else {
                                this.fetch_cloud_vaults(cx);
                            }
                        })),
                    ));
            }
            WizardPage::GoogleDrive => {
                if self.cached_google_connected && self.controller.default_vault_unlocked {
                    right = right.child(btn_or_disabled(
                        "wizard-restore-more",
                        "Restore another vault",
                        ButtonVariant::Secondary,
                        !is_busy,
                        Box::new(cx.listener(|this, _, _, cx| {
                            if this.controller.navigate_to(WizardPage::CloudRestore)
                                && !this.cloud_scan_complete
                            {
                                this.fetch_cloud_vaults(cx);
                            }
                            cx.notify();
                        })),
                    ));
                }
                right = right
                    .child(btn_or_disabled(
                        "wizard-skip-drive",
                        "Skip",
                        ButtonVariant::Secondary,
                        !is_busy,
                        Box::new(cx.listener(|this, _, _, cx| {
                            this.sync_default_opt_in = false;
                            this.controller.google_drive_skipped = true;
                            if let Err(e) = this.persist_checkpoint(|s| {
                                s.google_drive_skipped = true;
                                s.google_drive_sync_enabled = false;
                            }) {
                                this.set_local_validation_error(&e, cx);
                                return;
                            }
                            this.controller.continue_existing_after_drive();
                            cx.notify();
                        })),
                    ))
                    .child(btn_or_disabled(
                        "wizard-drive-next",
                        if self.cached_google_connected && !self.cloud_scan_complete {
                            "Check for backups"
                        } else if self.controller.reviews_drive_before_local_unlock()
                            && !self.controller.default_vault_unlocked
                        {
                            "Continue to unlock"
                        } else {
                            "Continue"
                        },
                        ButtonVariant::Primary,
                        !is_busy,
                        Box::new(cx.listener(|this, _, _, cx| {
                            if this.cached_google_connected && !this.cloud_scan_complete {
                                this.fetch_cloud_vaults(cx);
                            } else {
                                this.controller.continue_existing_after_drive();
                                cx.notify();
                            }
                        })),
                    ));
            }
            WizardPage::CloudRestore => {
                if self.inventory.has_valid_default_vault() {
                    right = right.child(btn_or_disabled(
                        "wizard-cloud-next",
                        "Continue",
                        ButtonVariant::Primary,
                        !is_busy,
                        Box::new(cx.listener(|this, _, _, cx| {
                            this.controller.navigate_to(WizardPage::AdditionalVaults);
                            cx.notify();
                        })),
                    ));
                } else {
                    right = right.child(btn_or_disabled(
                        "wizard-start-fresh-keep-cloud",
                        "Start fresh and keep backups",
                        ButtonVariant::Secondary,
                        !is_busy,
                        Box::new(cx.listener(|this, _, _, cx| this.start_fresh_after_drive(cx))),
                    ));
                }
            }
            WizardPage::AdditionalVaults => {
                if self.cached_google_connected {
                    right = right.child(btn_or_disabled(
                        "wizard-add-restore",
                        "Restore another vault",
                        ButtonVariant::Secondary,
                        !is_busy,
                        Box::new(cx.listener(|this, _, _, cx| {
                            if this.controller.navigate_to(WizardPage::CloudRestore)
                                && !this.cloud_scan_complete
                            {
                                this.fetch_cloud_vaults(cx);
                            }
                            cx.notify();
                        })),
                    ));
                }
                right = right.child(btn_or_disabled(
                    "wizard-add-next",
                    "Continue",
                    ButtonVariant::Primary,
                    !is_busy,
                    Box::new(cx.listener(|this, _, _, cx| {
                        this.open_appearance_step(cx);
                    })),
                ));
            }
            WizardPage::Appearance => {
                right = right
                    .child(btn_or_disabled(
                        "wizard-appearance-skip",
                        "Keep current settings",
                        ButtonVariant::Secondary,
                        !is_busy && !self.appearance_loading(),
                        Box::new(cx.listener(|this, _, _, cx| this.skip_appearance(cx))),
                    ))
                    .child(btn_or_disabled(
                        "wizard-appearance-next",
                        "Continue",
                        ButtonVariant::Primary,
                        !is_busy && !self.appearance_loading(),
                        Box::new(cx.listener(|this, _, _, cx| {
                            this.open_connection_options(cx);
                        })),
                    ));
            }
            WizardPage::ConnectionOptions => {
                right = right
                    .child(btn_or_disabled(
                        "wizard-connection-skip",
                        "Keep current settings",
                        ButtonVariant::Secondary,
                        !is_busy,
                        Box::new(cx.listener(|this, _, _, cx| {
                            this.reset_connection_options();
                            this.scan_wizard_ssh_keys(cx);
                        })),
                    ))
                    .child(btn_or_disabled(
                        "wizard-connection-next",
                        if self.ssh_review_scanning() {
                            "Checking SSH keys…"
                        } else {
                            "Continue"
                        },
                        ButtonVariant::Primary,
                        !is_busy,
                        Box::new(cx.listener(|this, _, _, cx| this.scan_wizard_ssh_keys(cx))),
                    ));
            }
            WizardPage::SshKeyReview => {
                right = right.child(btn_or_disabled(
                    "wizard-ssh-review-next",
                    if self.ssh_review_has_undecided_keys() {
                        "Skip remaining keys"
                    } else {
                        "Continue"
                    },
                    ButtonVariant::Primary,
                    !is_busy && !self.ssh_review_writing(),
                    Box::new(cx.listener(|this, _, _, cx| {
                        this.controller.navigate_to(WizardPage::ReviewAndFinish);
                        cx.notify();
                    })),
                ));
            }
            WizardPage::ReviewAndFinish => {
                let is_launch_failed =
                    matches!(self.controller.operation, OperationState::Failed { .. });
                let label = if is_launch_failed {
                    "Retry Launch"
                } else {
                    "Launch Shellumi"
                };
                right = right.child(btn_or_disabled(
                    "wizard-launch-btn",
                    label,
                    ButtonVariant::Primary,
                    !is_busy && self.inventory.has_valid_default_vault(),
                    Box::new(cx.listener(|this, _, _, cx| {
                        this.finish_and_launch(cx);
                    })),
                ));
            }
            WizardPage::DiscardConfirm
            | WizardPage::InterruptedMigration
            | WizardPage::InterruptedDiscard
            | WizardPage::InconsistentInstallation => {}
        }

        div()
            .id("wizard-footer")
            .w_full()
            .flex_shrink_0()
            .px_6()
            .py_4()
            .border_t_1()
            .border_color(rgb(MacTheme::SEPARATOR))
            .bg(rgb(MacTheme::SURFACE))
            .flex()
            .items_center()
            .justify_between()
            .child(btn_or_disabled(
                "wizard-back-btn",
                "Back",
                ButtonVariant::Secondary,
                can_back && !is_busy && !self.ssh_review_writing(),
                Box::new(cx.listener(|this, _, _, cx| {
                    if this.controller.current_page == WizardPage::ReviewAndFinish
                        && this.ssh_review_has_undecided_keys()
                    {
                        this.controller.navigate_to(WizardPage::SshKeyReview);
                    } else if this.controller.go_back()
                        && this.controller.current_page == WizardPage::Appearance
                    {
                        this.open_appearance_step(cx);
                    }
                    cx.notify();
                })),
            ))
            .child(right)
    }
}

impl Render for SetupWizardView {
    fn render(&mut self, window: &mut Window, cx: &mut Context<Self>) -> impl IntoElement {
        let preview = shellumi_ui::theme::WindowThemePreview::new(
            self.wizard_preview_scheme(),
            matches!(
                cx.window_appearance(),
                gpui::WindowAppearance::Light | gpui::WindowAppearance::VibrantLight
            ),
        );
        let root = preview.scope(|| self.render_wizard(window, cx));
        preview.wrap(root)
    }
}

impl SetupWizardView {
    fn render_wizard(&mut self, window: &mut Window, cx: &mut Context<Self>) -> impl IntoElement {
        let chrome = ChromeMetrics::from_window(window);
        let viewport_w = f32::from(window.bounds().size.width);
        let show_sidebar = viewport_w >= 820.0;
        let main_w = if show_sidebar {
            (viewport_w - 220.0).max(320.0)
        } else {
            viewport_w.max(320.0)
        };
        let col_w = (main_w - 48.0).clamp(280.0, 520.0);
        let steps = self.route_steps();

        let top_chrome = div()
            .id("wizard-titlebar")
            .w_full()
            .h(px(38.0))
            .flex_shrink_0()
            .pl(px(chrome.left_reserved_width))
            .pr_4()
            .border_b_1()
            .border_color(rgb(MacTheme::SEPARATOR))
            .bg(rgb(MacTheme::SURFACE))
            .flex()
            .items_center()
            .justify_between()
            .child(
                div()
                    .text_xs()
                    .font_weight(FontWeight::MEDIUM)
                    .text_color(rgb(MacTheme::TEXT_SECONDARY))
                    .child(SharedString::from(format!(
                        "Shellumi Setup — {}",
                        self.controller.current_page.title()
                    ))),
            )
            .when(!show_sidebar, |d| {
                let idx = steps
                    .iter()
                    .position(|(p, _)| *p == self.controller.current_page)
                    .unwrap_or(0);
                d.child(
                    div()
                        .text_xs()
                        .text_color(rgb(MacTheme::TEXT_TERTIARY))
                        .child(format!("Step {} of {}", idx + 1, steps.len().max(1))),
                )
            });

        let page = self.controller.current_page;
        if self.content_scroll_page != Some(page) {
            self.content_scroll_page = Some(page);
            self.content_scroll = gpui::ScrollHandle::new();
        }
        let body = shellumi_ui::motion::enter(
            self.render_page_body(cx),
            page.title(),
            self.interface_animations
                && matches!(
                    page,
                    WizardPage::FreshWelcome
                        | WizardPage::GoogleDrive
                        | WizardPage::CloudRestore
                        | WizardPage::AdditionalVaults
                        | WizardPage::Appearance
                        | WizardPage::ConnectionOptions
                        | WizardPage::SshKeyReview
                        | WizardPage::ReviewAndFinish
                ),
            shellumi_ui::motion::Entrance::Wizard,
        );
        let mut content_col = div()
            .w(px(col_w))
            .flex_shrink_0()
            .py_6()
            .px_6()
            .flex()
            .flex_col()
            .gap_4()
            .child(body);

        if let Some(banner) = self.render_operation_banner(cx) {
            content_col = content_col.child(banner);
        }

        let main_pane = div()
            .flex_1()
            .min_w_0()
            .min_h_0()
            .flex()
            .flex_col()
            .bg(rgb(MacTheme::SURFACE))
            .child(
                div()
                    .id("wizard-scroll-body")
                    .flex_1()
                    .min_h_0()
                    .w_full()
                    .track_scroll(&self.content_scroll)
                    .overflow_y_scroll()
                    .flex()
                    .flex_col()
                    .items_center()
                    .child(content_col),
            )
            .child(self.render_footer(cx));

        div()
            .id("setup-wizard-window-root")
            .relative()
            .w_full()
            .h_full()
            .flex()
            .flex_col()
            .bg(rgb(MacTheme::SURFACE))
            .child(top_chrome)
            .child(
                div()
                    .flex_1()
                    .min_h_0()
                    .min_w_0()
                    .w_full()
                    .flex()
                    .flex_row()
                    .when(show_sidebar, |d| d.child(self.render_sidebar(&steps)))
                    .child(main_pane),
            )
            .children(
                self.previous_theme_preview
                    .filter(|_| self.interface_animations)
                    .map(|previous| {
                        shellumi_ui::motion::theme_transition(
                            ("wizard-theme-transition", self.theme_preview_revision),
                            previous.preview_color(MacTheme::SURFACE),
                        )
                    }),
            )
    }
}

fn initial_wizard_scheme(
    first_run: bool,
    saved: shellumi_ui::theme::AppScheme,
) -> shellumi_ui::theme::AppScheme {
    if first_run {
        shellumi_ui::theme::AppScheme::System
    } else {
        saved
    }
}

#[cfg(test)]
mod theme_tests {
    use super::initial_wizard_scheme;
    use shellumi_ui::theme::AppScheme;

    #[test]
    fn wizard_uses_system_on_first_run_and_preserves_existing_appearance() {
        assert_eq!(
            initial_wizard_scheme(true, AppScheme::Dark),
            AppScheme::System
        );
        assert_eq!(
            initial_wizard_scheme(false, AppScheme::Midnight),
            AppScheme::Midnight
        );
    }
}
