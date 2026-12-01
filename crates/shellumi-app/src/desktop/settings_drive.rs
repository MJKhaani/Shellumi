//! Direct Google Drive authentication without entering onboarding or changing vault consent.
use super::*;
use shellumi_core::sync::{
    build_google_drive_auth_url, generate_pkce_challenge, resolve_google_oauth_config,
    save_custom_google_oauth_config, OAuthCallbackListener,
};
use std::sync::atomic::{AtomicBool, Ordering};

static CONNECTING: AtomicBool = AtomicBool::new(false);

impl Shellumi {
    pub(super) fn google_drive_settings(&self, cx: &mut Context<Self>) -> gpui::Div {
        use shellumi_ui::components::notice::{notice_card, NoticeKind};
        let mut content = div()
            .flex()
            .flex_col()
            .gap_3()
            .p_4()
            .rounded_lg()
            .bg(rgb(MacTheme::SURFACE))
            .child(
                div()
                    .flex()
                    .items_center()
                    .gap_2()
                    .child(crate::ui::icon::render_icon("google_drive", false, 26.0))
                    .child(heading("Google Drive")),
            )
            .child(muted("Connect your Google account directly. Authentication alone never enables synchronization for a vault."))
            .child(
                div().flex().flex_wrap().gap_2().child(primary(
                    "drive-connect-settings",
                    if self.desktop.drive_connecting { "Waiting for browser…" } else { "Connect / Reauthenticate" },
                )
                .on_click(cx.listener(|app, _, _, cx| app.connect_drive_from_settings(cx))))
                .child(button("drive-advanced-settings", "Custom OAuth configuration").on_click(
                    cx.listener(|app, _, _, cx| {
                        app.desktop.drive_advanced = !app.desktop.drive_advanced;
                        cx.notify();
                    }),
                )),
            );
        if self.desktop.drive_advanced {
            content = content
                .child(muted("For self-built clients: enter both your Google Cloud Desktop OAuth client ID and matching client secret. They are saved to the platform credential store after successful authentication."))
                .child(self.desktop.drive_client_id.clone())
                .child(self.desktop.drive_client_secret.clone());
        }
        if let Some((success, message)) = &self.desktop.drive_notice {
            content = content.child(notice_card(
                if *success {
                    NoticeKind::Success
                } else {
                    NoticeKind::Error
                },
                None,
                message.clone(),
            ));
        }
        content
    }

    fn connect_drive_from_settings(&mut self, cx: &mut Context<Self>) {
        if CONNECTING.swap(true, Ordering::AcqRel) {
            self.desktop.drive_notice = Some((
                false,
                "Another Google Drive authentication is in progress.".into(),
            ));
            cx.notify();
            return;
        }
        let custom_id = if self.desktop.drive_advanced {
            self.desktop
                .drive_client_id
                .read(cx)
                .value()
                .trim()
                .to_owned()
        } else {
            String::new()
        };
        let custom_secret = zeroize::Zeroizing::new(if self.desktop.drive_advanced {
            self.desktop.drive_client_secret.read(cx).value().to_owned()
        } else {
            String::new()
        });
        self.desktop
            .drive_client_secret
            .update(cx, |input, cx| input.set_value("", cx));
        self.desktop.drive_connecting = true;
        self.desktop.drive_notice = None;
        cx.notify();
        // Configuration and credential store operations are not performed during render.
        let prepare = cx.background_executor().spawn(async move {
            let store = shellumi_core::default_credential_store();
            let custom = !custom_id.is_empty();
            let cfg = resolve_google_oauth_config(
                store.as_ref(),
                custom.then_some((custom_id.as_str(), Some(custom_secret.as_str()))),
            )
            .map_err(|_| "Could not read or validate Google OAuth configuration.".to_owned())?
            .ok_or_else(|| "No OAuth client is configured. Open Custom OAuth configuration or use an official build.".to_owned())?;
            if cfg.client_secret.is_none() {
                return Err("Google Desktop OAuth client secret is missing. Use an official build or enter the matching client ID and secret.".to_string());
            }
            let listener = OAuthCallbackListener::bind_ephemeral()
                .map_err(|_| "Could not start the local OAuth callback listener.".to_owned())?;
            let redirect = listener.redirect_uri();
            let pkce = generate_pkce_challenge()
                .map_err(|_| "Could not generate the OAuth PKCE challenge.".to_owned())?;
            let state = uuid::Uuid::new_v4().to_string();
            let url = build_google_drive_auth_url(&cfg.client_id, &redirect, &pkce, &state);
            Ok::<_, String>((cfg, custom, listener, redirect, pkce, state, url))
        });
        cx.spawn(async move |app, cx| {
            let result = match prepare.await {
                Ok((cfg, custom, listener, redirect, pkce, state, url)) => {
                    if app.update(cx, |_, cx| cx.open_url(&url)).is_err() {
                        CONNECTING.store(false, Ordering::Release);
                        return;
                    }
                    cx.background_executor().spawn(async move {
                        let code = listener.wait_for_code(&state, std::time::Duration::from_secs(120))
                            .map_err(|_| "Google authorization was cancelled, rejected, or timed out.".to_owned())?;
                        let client = GoogleDriveSyncClient::new(SystemHttpTransport::default(), &cfg.client_id)
                            .with_client_secret(cfg.client_secret.clone());
                        let now = std::time::SystemTime::now()
                            .duration_since(std::time::UNIX_EPOCH)
                            .unwrap_or_default()
                            .as_secs();
                        let bundle = client.exchange_code(&code, &pkce.code_verifier, &redirect, now)
                            .map_err(|_| "Google token exchange failed. Verify the desktop OAuth credentials and consent screen.".to_owned())?
                            .with_client_id(cfg.client_id.clone());
                        let store = shellumi_core::default_credential_store();
                        if custom {
                            save_custom_google_oauth_config(store.as_ref(), &cfg.client_id, cfg.client_secret.as_deref())
                                .map_err(|_| "Could not securely save custom OAuth configuration.".to_owned())?;
                        }
                        bundle.save_to_store(store.as_ref())
                            .map_err(|_| "Could not securely save the Google OAuth token.".to_owned())?;
                        Ok::<_, String>(())
                    }).await
                }
                Err(error) => Err(error),
            };
            CONNECTING.store(false, Ordering::Release);
            let _ = app.update(cx, |app, cx| {
                app.desktop.drive_connecting = false;
                app.desktop.drive_notice = Some(match result {
                    Ok(()) => {
                        tracing::info!("Google Drive authenticated through Settings");
                        (true, "Google Drive connected. Enable consent for each vault you want to sync.".into())
                    }
                    Err(error) => {
                        tracing::warn!("Google Drive settings authentication failed");
                        (false, error)
                    }
                });
                cx.notify();
            });
        }).detach();
    }
}
