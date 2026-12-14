//! Update review, download progress and explicit installation handoff.
use super::*;
use shellumi_core::update::{self, UpdateTransfer};
use shellumi_ui::components::{
    action_icon::ActionIcon,
    button::{AppButton, ButtonSize, ButtonVariant},
    notice::{notice_card, NoticeKind},
    safety_alert::alert_backdrop,
};
use std::sync::Arc;
use std::time::Duration;

fn update_stage_root() -> Result<std::path::PathBuf, String> {
    Ok(crate::data_path::default_data_dir()?.join("updates"))
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum ReadyAction {
    Restart,
    OpenInstaller,
    OpenFolder,
}

impl ReadyAction {
    fn for_installation(os: &str, can_restart: bool) -> Self {
        match (os, can_restart) {
            ("windows", true) => Self::Restart,
            ("macos" | "linux", _) => Self::OpenInstaller,
            _ => Self::OpenFolder,
        }
    }

    fn current() -> Self {
        #[cfg(target_os = "windows")]
        let can_restart = crate::desktop_update::eligible_to_restart();
        #[cfg(not(target_os = "windows"))]
        let can_restart = false;
        Self::for_installation(std::env::consts::OS, can_restart)
    }

    fn label(self) -> &'static str {
        match self {
            Self::Restart => "Install & restart",
            Self::OpenInstaller => "Open installer",
            Self::OpenFolder => "Open download folder",
        }
    }
}

fn display_size(bytes: u64) -> String {
    format!("{:.1} MB", bytes as f64 / 1_000_000.0)
}

fn progress_percent(received: u64, total: u64) -> u64 {
    received
        .min(total)
        .saturating_mul(100)
        .checked_div(total)
        .unwrap_or(0)
}

impl Shellumi {
    pub(crate) fn open_update_dialog(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        self.desktop.update_dialog_open = true;
        window.focus(&self.desktop.update_dialog_focus);
        if !matches!(self.desktop.update_result, Some(Ok(Some(_)))) {
            self.check_application_update_impl(false, cx);
        }
        cx.notify();
    }

    pub(crate) fn dismiss_update_dialog(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        self.desktop.update_dialog_open = false;
        #[cfg(target_os = "windows")]
        {
            self.desktop.update_restart_request =
                self.desktop.update_restart_request.wrapping_add(1);
        }
        window.focus(&self.focus);
        cx.notify();
    }

    fn check_application_update_impl(&mut self, startup: bool, cx: &mut Context<Self>) {
        if self.desktop.update_checking
            || self.desktop.update_downloading
            || self.desktop.update_opening
        {
            return;
        }
        self.desktop.update_checking = true;
        self.desktop.update_result = None;
        self.desktop.update_notice = None;
        let channel = self.desktop.preferences.update_channel;
        cx.notify();
        let task = cx.background_executor().spawn(async move {
            if let Ok(root) = update_stage_root() {
                if let Some((update, package)) = update::recover_staged_update(&root, channel) {
                    return (Ok(Some(update)), Some(package));
                }
            }
            (
                update::check_release_on_channel(
                    &shellumi_core::SystemHttpTransport::default(),
                    env!("CARGO_PKG_VERSION"),
                    channel,
                ),
                None,
            )
        });
        cx.spawn(async move |app, cx| {
            let (result, staged) = task.await;
            let _ = app.update(cx, |app, cx| {
                app.desktop.update_checking = false;
                if app.desktop.preferences.update_channel == channel {
                    if startup {
                        if let Ok(Some(update)) = &result {
                            app.send_native_notification(
                                "Shellumi update available".into(),
                                format!(
                                    "Version {} is available. Open Settings → Updates.",
                                    update.version
                                ),
                                false,
                                cx,
                            );
                        }
                    }
                    app.desktop.update_result = Some(result);
                    app.desktop.update_staged = staged.map(Ok);
                }
                cx.notify();
            });
        })
        .detach();
    }

    pub(crate) fn check_application_update_at_startup(&mut self, cx: &mut Context<Self>) {
        static CHECKED: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);
        if self.desktop.preferences.automatic_update_check
            && !CHECKED.swap(true, std::sync::atomic::Ordering::AcqRel)
        {
            self.check_application_update_impl(true, cx);
        }
    }

    fn start_update_download(&mut self, cx: &mut Context<Self>) {
        if self.desktop.update_downloading
            || self.desktop.update_checking
            || self.desktop.update_opening
            || matches!(self.desktop.update_staged, Some(Ok(_)))
            || update::pinned_update_key().is_none()
        {
            return;
        }
        let Some(Ok(Some(update))) = &self.desktop.update_result else {
            return;
        };
        let update = update.clone();
        let transfer = Arc::new(UpdateTransfer::default());
        let worker = transfer.clone();
        self.desktop.update_downloading = true;
        self.desktop.update_staged = None;
        self.desktop.update_notice = None;
        self.desktop.update_transfer = Some(transfer.clone());
        cx.notify();
        let task = cx.background_executor().spawn(async move {
            let root = update_stage_root()?;
            update::stage_verified_update_with_progress(&update, &root, &worker)
        });
        let timer = cx.background_executor().clone();
        cx.spawn(async move |app, cx| loop {
            timer.timer(Duration::from_millis(250)).await;
            if !app
                .update(cx, |app, cx| {
                    if !app.desktop.update_downloading {
                        return false;
                    }
                    if app.desktop.update_dialog_open {
                        cx.notify();
                    }
                    true
                })
                .unwrap_or(false)
            {
                break;
            }
        })
        .detach();
        cx.spawn(async move |app, cx| {
            let result = task.await;
            let _ = app.update(cx, |app, cx| {
                app.desktop.update_downloading = false;
                app.desktop.update_transfer = None;
                if transfer.is_cancelled() && result.is_err() {
                    app.desktop.update_notice = Some("Download canceled.".into());
                } else {
                    if let Err(error) = &result {
                        tracing::warn!(%error, "Verified update download failed");
                    }
                    app.desktop.update_staged = Some(result);
                }
                cx.notify();
            });
        })
        .detach();
    }

    pub(crate) fn cancel_update_transfer(&self) {
        if let Some(transfer) = &self.desktop.update_transfer {
            transfer.cancel();
        }
    }

    pub(super) fn update_settings_action_label(&self) -> &'static str {
        if self.desktop.update_downloading {
            "View download"
        } else if matches!(self.desktop.update_staged, Some(Ok(_))) {
            "Review downloaded update"
        } else if matches!(self.desktop.update_result, Some(Ok(Some(_)))) {
            "Review update"
        } else {
            "Check for updates"
        }
    }

    pub(super) fn update_settings_status(&self) -> Option<String> {
        if self.desktop.update_downloading {
            return Some(
                "Downloading in the background. Shellumi will not restart automatically.".into(),
            );
        }
        if matches!(self.desktop.update_staged, Some(Ok(_))) {
            return Some("Package verified. Choose when to install.".into());
        }
        None
    }

    fn open_staged_installer(&mut self, action: ReadyAction, cx: &mut Context<Self>) {
        if self.desktop.update_opening || action == ReadyAction::Restart {
            return;
        }
        let (Some(Ok(Some(update))), Some(Ok(path))) =
            (&self.desktop.update_result, &self.desktop.update_staged)
        else {
            return;
        };
        let update = update.clone();
        let path = path.clone();
        self.desktop.update_opening = true;
        self.desktop.update_notice = None;
        cx.notify();
        let task = cx.background_executor().spawn(async move {
            update::reverify_staged_update(&update, &path)?;
            let destination = match action {
                ReadyAction::OpenInstaller => path.as_path(),
                _ => path.parent().ok_or("Missing update directory.")?,
            };
            let program = match std::env::consts::OS {
                "windows" => "explorer.exe",
                "macos" => "open",
                "linux" => "xdg-open",
                _ => return Err("Unsupported update platform.".to_owned()),
            };
            shellumi_core::process::background_command(program)
                .arg(destination)
                .spawn()
                .map_err(|_| "Could not open the verified update.".to_owned())?;
            Ok::<(), String>(())
        });
        cx.spawn(async move |app, cx| {
            let result = task.await;
            let _ = app.update(cx, |app, cx| {
                app.desktop.update_opening = false;
                if let Err(error) = result {
                    tracing::warn!(%error, "Update installer handoff failed");
                    app.desktop.update_notice = Some(error);
                }
                cx.notify();
            });
        })
        .detach();
    }

    #[cfg(target_os = "windows")]
    fn update_restart_blocker(&self, cx: &App) -> Option<&'static str> {
        if cx.windows().len() != 1 {
            return Some("Close other Shellumi windows before restarting.");
        }
        if !self.tabs.is_empty() || !self.sftp_jobs.is_empty() {
            return Some("Close open sessions and finish transfers before restarting.");
        }
        if self.inspector_coordinator.is_dirty()
            || self.desktop.editor.is_some()
            || self.form.is_some()
        {
            return Some("Save or close open editors before restarting.");
        }
        if self.desktop.busy
            || self.saving
            || self.drive_sync_in_progress
            || self.desktop.drive_backup_busy
        {
            return Some("Wait for the current vault operation to finish before restarting.");
        }
        None
    }

    #[cfg(target_os = "windows")]
    fn restart_for_update(&mut self, cx: &mut Context<Self>) {
        if self.desktop.update_opening || !crate::desktop_update::eligible_to_restart() {
            return;
        }
        if let Some(reason) = self.update_restart_blocker(cx) {
            self.desktop.update_notice = Some(reason.into());
            cx.notify();
            return;
        }
        let (Some(Ok(Some(update))), Some(Ok(path))) =
            (&self.desktop.update_result, &self.desktop.update_staged)
        else {
            return;
        };
        let update = update.clone();
        let path = path.clone();
        self.desktop.update_opening = true;
        self.desktop.update_notice = None;
        cx.notify();
        self.desktop.update_restart_request = self.desktop.update_restart_request.wrapping_add(1);
        let request = self.desktop.update_restart_request;
        let task = cx
            .background_executor()
            .spawn(async move { crate::desktop_update::prepare_restart(&update, &path) });
        cx.spawn(async move |app, cx| {
            let prepared = task.await;
            let _ = app.update(cx, |app, cx| {
                app.desktop.update_opening = false;
                let outcome = prepared.and_then(|permit| {
                    if !app.desktop.update_dialog_open
                        || app.desktop.update_restart_request != request
                    {
                        return Err("Restart postponed. The download is still ready.".into());
                    }
                    if let Some(reason) = app.update_restart_blocker(cx) {
                        return Err(reason.into());
                    }
                    crate::desktop_update::authorize_restart(permit)
                });
                match outcome {
                    // The blocker check above covers all live windows before the
                    // authenticated helper is authorized; use normal quit hooks.
                    Ok(()) => cx.quit(),
                    Err(error) => {
                        tracing::warn!(%error, "Update restart was not authorized");
                        app.desktop.update_notice = Some(error);
                    }
                }
                cx.notify();
            });
        })
        .detach();
    }

    fn apply_ready_update(&mut self, cx: &mut Context<Self>) {
        let action = ReadyAction::current();
        #[cfg(target_os = "windows")]
        if action == ReadyAction::Restart {
            self.restart_for_update(cx);
            return;
        }
        self.open_staged_installer(action, cx);
    }

    pub(crate) fn render_update_dialog(&self, cx: &mut Context<Self>) -> Option<gpui::AnyElement> {
        if !self.desktop.update_dialog_open {
            return None;
        }
        let available = self
            .desktop
            .update_result
            .as_ref()
            .and_then(|result| result.as_ref().ok())
            .and_then(Option::as_ref);
        let ready = matches!(self.desktop.update_staged, Some(Ok(_)));
        let downloading = self.desktop.update_downloading;
        let action = ReadyAction::current();
        let title = if ready {
            if action == ReadyAction::Restart {
                "Ready to restart"
            } else {
                "Update downloaded"
            }
        } else if downloading {
            "Downloading update"
        } else if available.is_some() {
            "Update available"
        } else {
            "Shellumi updates"
        };
        let icon = if ready {
            "refresh"
        } else if downloading {
            "sync_download"
        } else {
            "download"
        };
        let version = available.map(|update| {
            if ready || downloading {
                format!("Shellumi {}", update.version)
            } else {
                format!("{}  →  {}", env!("CARGO_PKG_VERSION"), update.version)
            }
        });
        let close_text = if ready && action == ReadyAction::Restart {
            "Restart later"
        } else if downloading {
            "Keep working"
        } else if available.is_some() {
            "Later"
        } else {
            "Close"
        };
        let dismiss = cx.listener(|app, _, window, cx| app.dismiss_update_dialog(window, cx));

        let header = div()
            .flex()
            .items_start()
            .gap_3()
            .flex_shrink_0()
            .child(
                div()
                    .size(px(44.0))
                    .flex_shrink_0()
                    .rounded_md()
                    .bg(rgb(MacTheme::CONTENT_BG))
                    .flex()
                    .items_center()
                    .justify_center()
                    .child(crate::ui::icon::render_icon(icon, false, 28.0)),
            )
            .child(
                div()
                    .flex_1()
                    .min_w_0()
                    .flex()
                    .flex_col()
                    .gap_1()
                    .child(
                        div()
                            .w_full()
                            .text_xl()
                            .font_weight(FontWeight::BOLD)
                            .child(title),
                    )
                    .children(version.map(muted)),
            )
            .child(
                AppButton::compact_toolbar(
                    "close-update-dialog",
                    ActionIcon::Close.render(),
                    close_text,
                    ButtonVariant::Ghost,
                    false,
                )
                .on_click(dismiss),
            );

        let mut body = div()
            .id("update-dialog-content")
            .w_full()
            .min_w_0()
            .min_h_0()
            .max_h(px(300.0))
            .overflow_y_scroll()
            .flex()
            .flex_col()
            .gap_3();
        let mut actions = div()
            .flex()
            .flex_wrap()
            .justify_end()
            .items_center()
            .gap_2()
            .flex_shrink_0();

        if ready {
            body = body.child(notice_card(NoticeKind::Success, None, "Package verified"));
            body = match action {
                ReadyAction::Restart => body
                    .child(heading("Shellumi will install the update and reopen."))
                    .child(muted("Finish sessions and transfers and close other windows before restarting. If a vault needs a schema upgrade, Shellumi creates an encrypted recovery copy before migrating."))
                    .child(muted("Experimental portable install. Existing shortcuts still launch the old version.")),
                ReadyAction::OpenInstaller => body.child(muted(
                    "Open the verified package in your system installer. Shellumi won’t replace this installation or restart automatically. Close active sessions before installing.",
                )),
                ReadyAction::OpenFolder => body.child(muted(
                    "Open the verified package’s folder to install it manually. Shellumi won’t close or restart automatically.",
                )),
            };
            actions = actions.child(
                AppButton::new("update-restart-later", close_text, ButtonVariant::Secondary)
                    .on_click(
                        cx.listener(|app, _, window, cx| app.dismiss_update_dialog(window, cx)),
                    ),
            );
            actions = if self.desktop.update_opening {
                actions.child(AppButton::disabled("Preparing…", ButtonSize::Md))
            } else {
                actions.child(
                    AppButton::new("update-install", action.label(), ButtonVariant::Primary)
                        .on_click(cx.listener(|app, _, _, cx| app.apply_ready_update(cx))),
                )
            };
        } else if downloading {
            if let Some((received, total)) = self
                .desktop
                .update_transfer
                .as_ref()
                .and_then(|transfer| transfer.progress())
            {
                let percent = progress_percent(received, total);
                body = body
                    .child(
                        div()
                            .flex()
                            .justify_between()
                            .gap_2()
                            .child(heading(format!(
                                "{} of {}",
                                display_size(received),
                                display_size(total)
                            )))
                            .child(muted(format!("{percent}%"))),
                    )
                    .child(
                        div()
                            .w_full()
                            .h(px(8.0))
                            .rounded_full()
                            .bg(rgb(MacTheme::SEPARATOR))
                            .child(
                                div()
                                    .h_full()
                                    .w(gpui::relative(percent as f32 / 100.0))
                                    .rounded_full()
                                    .bg(rgb(MacTheme::ACCENT_BLUE)),
                            ),
                    );
                body = body.child(muted(if received >= total {
                    "Verifying the downloaded package…"
                } else {
                    "Shellumi will verify the package before installation."
                }));
            } else {
                body = body.child(muted("Authenticating the signed update manifest…"));
            }
            let canceled = self
                .desktop
                .update_transfer
                .as_ref()
                .is_some_and(|transfer| transfer.is_cancelled());
            actions = if canceled {
                actions.child(AppButton::disabled("Canceling…", ButtonSize::Md))
            } else {
                actions.child(
                    AppButton::new(
                        "update-cancel-download",
                        "Cancel download",
                        ButtonVariant::Secondary,
                    )
                    .on_click(cx.listener(|app, _, _, cx| {
                        app.cancel_update_transfer();
                        cx.notify();
                    })),
                )
            };
            actions = actions.child(
                AppButton::new(
                    "update-keep-working",
                    "Keep working",
                    ButtonVariant::Primary,
                )
                .on_click(cx.listener(|app, _, window, cx| app.dismiss_update_dialog(window, cx))),
            );
        } else if let Some(update) = available {
            let notes = div()
                .w_full()
                .min_w_0()
                .rounded_md()
                .border_1()
                .border_color(rgb(MacTheme::SEPARATOR))
                .bg(rgb(MacTheme::CONTENT_BG))
                .flex()
                .flex_col()
                .gap_2()
                .p_3()
                .child(heading("What’s new"))
                .children(
                    update
                        .release_notes
                        .iter()
                        .cloned()
                        .map(|note| muted(note).w_full()),
                )
                .when(update.release_notes.is_empty(), |view| {
                    view.child(muted("Read the full notes on the official release page."))
                });
            let url = update.release_url.clone();
            body = body.child(notes).child(
                AppButton::new(
                    "update-release-notes",
                    "Official release notes",
                    ButtonVariant::Ghost,
                )
                .on_click(move |_, _, cx| cx.open_url(&url)),
            );
            let channel = self.desktop.preferences.update_channel.label();
            let info = update.advertised_size.map_or_else(
                || format!("{channel} channel"),
                |size| format!("{channel} channel  ·  {}", display_size(size)),
            );
            actions = actions.child(muted(info).mr_auto()).child(
                AppButton::new("update-later", "Later", ButtonVariant::Secondary).on_click(
                    cx.listener(|app, _, window, cx| app.dismiss_update_dialog(window, cx)),
                ),
            );
            if update::pinned_update_key().is_some() {
                actions = actions.child(
                    AppButton::new("update-download", "Download update", ButtonVariant::Primary)
                        .on_click(cx.listener(|app, _, _, cx| app.start_update_download(cx))),
                );
            } else {
                body = body.child(muted("This build has no trusted signing key. Download manually from the official release."));
            }
        } else {
            body = body.child(muted(match &self.desktop.update_result {
                None if self.desktop.update_checking => {
                    "Checking for a newer compatible release…".to_owned()
                }
                Some(Err(error)) => format!("Could not check for updates: {error}"),
                _ => "No newer compatible release found on this channel.".to_owned(),
            }));
            actions = actions.child(
                AppButton::new("update-close", "Close", ButtonVariant::Secondary).on_click(
                    cx.listener(|app, _, window, cx| app.dismiss_update_dialog(window, cx)),
                ),
            );
        }
        if let Some(Err(error)) = &self.desktop.update_staged {
            body = body.child(notice_card(NoticeKind::Error, None, error.clone()));
        }
        if let Some(notice) = &self.desktop.update_notice {
            body = body.child(notice_card(NoticeKind::Info, None, notice.clone()));
        }
        let contents = panel()
            .w(px(590.0))
            .max_w_full()
            .max_h_full()
            .min_h_0()
            .flex()
            .flex_col()
            .gap_4()
            .shadow_lg()
            .child(header)
            .child(body)
            .child(
                actions
                    .pt_3()
                    .border_t_1()
                    .border_color(rgb(MacTheme::SEPARATOR)),
            );
        Some(
            alert_backdrop(contents)
                .id("shellumi-update-dialog")
                .track_focus(&self.desktop.update_dialog_focus)
                .into_any_element(),
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn updater_only_offers_restart_for_supported_windows_installations() {
        assert_eq!(
            ReadyAction::for_installation("windows", true),
            ReadyAction::Restart
        );
        assert_eq!(
            ReadyAction::for_installation("windows", false),
            ReadyAction::OpenFolder
        );
        for os in ["macos", "linux"] {
            assert_eq!(
                ReadyAction::for_installation(os, false),
                ReadyAction::OpenInstaller
            );
        }
        assert_eq!(progress_percent(24, 38), 63);
        assert_eq!(progress_percent(80, 38), 100);
        assert_eq!(progress_percent(0, 0), 0);
    }
}
