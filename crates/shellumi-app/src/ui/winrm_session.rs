//! Native window for one opt-in remote Windows PowerShell command session.
use crate::{
    text_input::TextInput,
    theme::{rgb, MacTheme},
    ui::{
        components::{inline_notice, AppButton, ButtonVariant, PasswordField, TextField},
        window_chrome::shellumi_titlebar,
    },
    SavedHost, Shellumi,
};
use gpui::{
    div, prelude::*, px, size, Bounds, Context, Entity, Render, Window, WindowBounds, WindowOptions,
};
use shellumi_core::winrm::{
    session::{WinRmCancellation, WinRmSession},
    WinRmEndpoint,
};
use zeroize::Zeroizing;

pub(crate) struct WinRmSessionView {
    endpoint: WinRmEndpoint,
    title: String,
    username: Entity<TextInput>,
    password: Entity<TextInput>,
    command: Entity<TextInput>,
    session: Option<WinRmSession>,
    cancellation: WinRmCancellation,
    busy: bool,
    connected: bool,
    info: &'static str,
    output: String,
    generation: u64,
}

impl Shellumi {
    pub(crate) fn open_winrm_session(&mut self, host: &SavedHost, cx: &mut Context<Self>) {
        if !cfg!(target_os = "windows") {
            self.desktop.message = Some(
                "WinRM PowerShell sessions are available from the Windows desktop app only.".into(),
            );
            tracing::debug!("WinRM session blocked on unsupported client OS");
            cx.notify();
            return;
        }
        let Ok(endpoint) =
            WinRmEndpoint::from_saved_host(host.destination.host(), host.destination.port().get())
        else {
            self.desktop.message =
                Some("This saved host has an invalid WinRM HTTPS endpoint.".into());
            tracing::warn!("Rejected an invalid WinRM endpoint");
            cx.notify();
            return;
        };
        let title = host.name.clone();
        let initial_user = host.destination.username().to_owned();
        let opts = WindowOptions {
            window_bounds: Some(WindowBounds::Windowed(Bounds::centered(
                None,
                size(px(720.), px(510.)),
                cx,
            ))),
            window_min_size: Some(size(px(520.), px(400.))),
            titlebar: Some(shellumi_titlebar("Shellumi · WinRM".into())),
            window_decorations: Some(gpui::WindowDecorations::Server),
            ..Default::default()
        };
        self.winrm_windows
            .retain(|(_, handle)| handle.read(cx).is_ok());
        let result = cx.open_window(opts, |_, cx| {
            cx.new(|cx| WinRmSessionView {
                endpoint,
                title,
                username: cx
                    .new(|cx| TextInput::new(cx, &initial_user, "DOMAIN\\user or user@domain")),
                password: cx.new(|cx| TextInput::new(cx, "", "Windows account password").masked()),
                command: cx.new(|cx| TextInput::new(cx, "", "PowerShell command")),
                session: None,
                cancellation: WinRmCancellation::default(),
                busy: false,
                connected: false,
                info:
                    "Enter the Windows account password to connect with WinRM over trusted HTTPS.",
                output: String::new(),
                generation: 0,
            })
        });
        match result {
            Ok(handle) => self
                .winrm_windows
                .push((self.active_vault_id.clone(), handle)),
            Err(_) => {
                tracing::warn!("Could not open WinRM session window");
                self.desktop.message = Some("Could not open the WinRM window.".into());
                cx.notify();
            }
        }
    }
}

impl Shellumi {
    pub(crate) fn close_all_winrm_windows(&mut self, cx: &mut Context<Self>) {
        for (_, handle) in self.winrm_windows.drain(..) {
            let _ = handle.update(cx, |view, window, cx| {
                view.disconnect(cx);
                window.remove_window();
            });
        }
    }

    pub(crate) fn close_winrm_windows(&mut self, vault_id: &str, cx: &mut Context<Self>) {
        self.winrm_windows.retain(|(vault, handle)| {
            if vault == vault_id {
                let _ = handle.update(cx, |view, window, cx| {
                    view.disconnect(cx);
                    window.remove_window();
                });
                false
            } else {
                true
            }
        });
    }
}

impl WinRmSessionView {
    fn connect(&mut self, cx: &mut Context<Self>) {
        if self.busy || self.connected {
            return;
        }
        let username = self.username.read(cx).value().trim().to_owned();
        let password = Zeroizing::new(self.password.read(cx).value().to_owned());
        self.password.update(cx, |field, cx| field.clear_secret(cx));
        if username.is_empty() || password.is_empty() {
            self.info = "Enter the Windows account and password.";
            cx.notify();
            return;
        }
        self.cancellation = WinRmCancellation::default();
        let cancellation = self.cancellation.clone();
        let endpoint = self.endpoint.clone();
        let generation = self.generation;
        self.busy = true;
        self.info = "Connecting over verified HTTPS…";
        tracing::debug!("Starting user-requested WinRM session");
        let task = cx.background_executor().spawn(async move {
            WinRmSession::connect(endpoint, username, password, cancellation)
        });
        cx.spawn(async move |view, cx| {
            let result = task.await;
            let _ = view.update(cx, |this, cx| {
                if this.generation != generation {
                    return;
                }
                this.busy = false;
                match result {
                    Ok(session) => {
                        this.session = Some(session);
                        this.connected = true;
                        this.info = "Connected · Remote Windows PowerShell";
                    }
                    Err(message) => {
                        tracing::warn!("Could not establish the WinRM session");
                        this.info = message;
                    }
                }
                cx.notify();
            });
        })
        .detach();
        cx.notify();
    }

    fn send(&mut self, cx: &mut Context<Self>) {
        if self.busy || !self.connected {
            return;
        }
        let command = self.command.read(cx).value().trim().to_owned();
        if command.is_empty() || command.len() > 8_192 || command.contains(['\n', '\r', '\0']) {
            self.info = "Enter one nonempty PowerShell command (up to 8 KiB).";
            cx.notify();
            return;
        }
        let Some(mut session) = self.session.take() else {
            return;
        };
        self.command.update(cx, |field, cx| field.clear_secret(cx));
        self.busy = true;
        self.info = "Running command on the remote host…";
        let generation = self.generation;
        let task = cx.background_executor().spawn(async move {
            let result = session.invoke(&command);
            (session, result)
        });
        cx.spawn(async move |view, cx| {
            let (session, result) = task.await;
            let _ = view.update(cx, |this, cx| {
                if this.generation != generation {
                    return;
                }
                this.busy = false;
                match result {
                    Ok(output) => {
                        this.output = output;
                        this.session = Some(session);
                        this.info = "Connected · Remote Windows PowerShell";
                    }
                    Err(message) => {
                        tracing::warn!("The WinRM session closed during command execution");
                        this.connected = false;
                        this.info = message;
                    }
                }
                cx.notify();
            });
        })
        .detach();
        cx.notify();
    }

    fn disconnect(&mut self, cx: &mut Context<Self>) {
        self.generation = self.generation.wrapping_add(1);
        if self.session.take().is_none() {
            self.cancellation.cancel();
        }
        self.output.clear();
        self.password.update(cx, |field, cx| field.clear_secret(cx));
        self.command.update(cx, |field, cx| field.clear_secret(cx));
        self.connected = false;
        self.busy = false;
        self.info = "Disconnected.";
        tracing::debug!("WinRM session disconnected");
        cx.notify();
    }
}

impl Drop for WinRmSessionView {
    fn drop(&mut self) {
        if self.session.take().is_none() {
            self.cancellation.cancel();
        }
    }
}

impl Render for WinRmSessionView {
    fn render(&mut self, _: &mut Window, cx: &mut Context<Self>) -> impl IntoElement {
        let form = if self.busy {
            div()
        } else if self.connected {
            div()
                .flex()
                .flex_col()
                .gap_3()
                .child(TextField::new(
                    "Remote PowerShell command",
                    self.command.clone(),
                ))
                .child(
                    AppButton::new("winrm-run", "Run remotely", ButtonVariant::Primary)
                        .on_click(cx.listener(|view, _, _, cx| view.send(cx))),
                )
        } else {
            div()
                .flex()
                .flex_col()
                .gap_3()
                .child(TextField::new("Windows account", self.username.clone()))
                .child(PasswordField::new(
                    "Password (not saved)",
                    self.password.clone(),
                ))
                .child(
                    AppButton::new(
                        "winrm-connect",
                        "Connect with WinRM",
                        ButtonVariant::Primary,
                    )
                    .on_click(cx.listener(|view, _, _, cx| view.connect(cx))),
                )
        };
        div()
            .size_full()
            .flex()
            .flex_col()
            .gap_3()
            .p_4()
            .bg(rgb(MacTheme::SURFACE))
            .text_color(rgb(MacTheme::TEXT_PRIMARY))
            .child(div().text_lg().child(format!("{} · WinRM", self.title)))
            .child(inline_notice(None, self.info, false))
            .child(form)
            .when(self.busy || self.connected, |view| {
                view.child(
                    AppButton::new("winrm-disconnect", "Disconnect", ButtonVariant::Secondary)
                        .on_click(cx.listener(|view, _, _, cx| view.disconnect(cx))),
                )
            })
            .when(self.connected, |view| {
                view.child(
                    div()
                        .id("winrm-output")
                        .flex_1()
                        .min_h_0()
                        .overflow_y_scroll()
                        .child(self.output.clone()),
                )
            })
    }
}
