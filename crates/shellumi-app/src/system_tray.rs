//! Installation-local status icon and last-window lifecycle policy.
use gpui::{AnyWindowHandle, App, AppContext, Context, Global, Window};
use serde::{Deserialize, Serialize};
use std::io::{self, Read};
use std::path::{Path, PathBuf};

use crate::Shellumi;

const TRAY_SUPPORTED: bool = cfg!(any(
    target_os = "linux",
    target_os = "macos",
    target_os = "windows"
));
const CAN_HIDE: bool = cfg!(any(target_os = "macos", target_os = "windows"));
const PREFERENCES_FILE: &str = "system-tray.json";
const MAX_PREFERENCES_LEN: u64 = 512;

#[derive(Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub(crate) struct TrayPreferences {
    pub(crate) show_icon: bool,
    pub(crate) keep_running: bool,
}

impl TrayPreferences {
    fn normalized(mut self) -> Self {
        self.keep_running &= self.show_icon && CAN_HIDE;
        self
    }

    fn should_hide(self, icon_ready: bool, another_window: bool) -> bool {
        self.show_icon && self.keep_running && icon_ready && !another_window
    }
}

fn read_preferences(path: &Path) -> Result<TrayPreferences, String> {
    let file = match std::fs::File::open(path) {
        Ok(file) => file,
        Err(error) if error.kind() == io::ErrorKind::NotFound => {
            return Ok(TrayPreferences::default())
        }
        Err(error) => return Err(error.to_string()),
    };
    let mut bytes = Vec::new();
    file.take(MAX_PREFERENCES_LEN + 1)
        .read_to_end(&mut bytes)
        .map_err(|error| error.to_string())?;
    if bytes.len() as u64 > MAX_PREFERENCES_LEN {
        return Err("System tray preference is too large.".into());
    }
    serde_json::from_slice::<TrayPreferences>(&bytes)
        .map(TrayPreferences::normalized)
        .map_err(|error| error.to_string())
}

struct TrayState {
    path: Option<PathBuf>,
    database: Option<String>,
    preferences: TrayPreferences,
    saving: bool,
    native: Option<platform::StatusIcon>,
    hidden: Option<AnyWindowHandle>,
    hide_generation: u64,
}

impl Global for TrayState {}

#[derive(Clone, Copy)]
enum MenuAction {
    Show,
    Quit,
}

#[derive(Default)]
pub(crate) struct SettingsState {
    pub(crate) preferences: TrayPreferences,
    pub(crate) icon_supported: bool,
    pub(crate) hide_supported: bool,
    pub(crate) icon_unavailable: bool,
    pub(crate) saving: bool,
}

pub(crate) fn settings(cx: &App) -> SettingsState {
    cx.try_global::<TrayState>()
        .map_or_else(SettingsState::default, |state| SettingsState {
            preferences: state.preferences,
            icon_supported: TRAY_SUPPORTED && state.path.is_some(),
            hide_supported: CAN_HIDE,
            icon_unavailable: state.preferences.show_icon && state.native.is_none(),
            saving: state.saving,
        })
}

pub(crate) fn with_native_reopen(application: gpui::Application) -> gpui::Application {
    application.on_reopen(|cx| {
        if cx
            .try_global::<TrayState>()
            .is_some_and(|state| state.preferences.show_icon || state.hidden.is_some())
        {
            show(cx);
        }
    });
    application
}

/// Install the application-global menu receiver only in the actual launcher.
/// Harnesses and the setup-only window do not register an icon.
pub(crate) fn initialize(database: Option<&str>, cx: &mut App) {
    let path = database
        .map(|database| crate::data_path::resolve_root_dir(Path::new(database)))
        .or_else(|| crate::data_path::default_data_dir().ok())
        .map(|root| root.join(PREFERENCES_FILE));
    let preferences = path
        .as_deref()
        .map(read_preferences)
        .transpose()
        .unwrap_or_else(|_| {
            tracing::warn!("Could not read tray preferences; keeping normal window closing");
            None
        })
        .unwrap_or_default();
    cx.set_global(TrayState {
        path,
        database: None,
        preferences,
        saving: false,
        native: None,
        hidden: None,
        hide_generation: 0,
    });
    let (sender, actions) = async_channel::bounded(16);
    platform::listen(sender);
    cx.spawn(async move |cx| {
        while let Ok(action) = actions.recv().await {
            if cx
                .update(|cx| match action {
                    MenuAction::Show => show(cx),
                    MenuAction::Quit => request_quit(cx),
                })
                .is_err()
            {
                break;
            }
        }
    })
    .detach();
}

pub(crate) fn main_window_ready(database: String, cx: &mut App) {
    let Some(state) = cx.try_global::<TrayState>() else {
        return;
    };
    let first = state.database.is_none();
    if first {
        cx.global_mut::<TrayState>().database = Some(database);
        refresh_native(cx);
    }
}

fn refresh_native(cx: &mut App) {
    let state = cx.global_mut::<TrayState>();
    if !state.preferences.show_icon || state.database.is_none() {
        state.native = None;
    } else if state.native.is_none() {
        match platform::StatusIcon::new() {
            Ok(icon) => {
                tracing::debug!("Created the Shellumi status-area icon");
                state.native = Some(icon);
            }
            Err(_) => tracing::warn!("Could not create the Shellumi status-area icon"),
        }
    }
}

pub(crate) fn retry(cx: &mut Context<Shellumi>) {
    cx.defer(|cx| {
        refresh_native(cx);
        cx.refresh_windows();
    });
}

pub(crate) fn change_preference(icon: bool, cx: &mut Context<Shellumi>) {
    let Some(current) = cx.try_global::<TrayState>() else {
        return;
    };
    if current.saving || !TRAY_SUPPORTED {
        return;
    }
    let Some(path) = current.path.clone() else {
        return;
    };
    let mut preferences = current.preferences;
    if icon {
        preferences.show_icon = !preferences.show_icon;
    } else if CAN_HIDE && preferences.show_icon && current.native.is_some() {
        preferences.keep_running = !preferences.keep_running;
    } else {
        return;
    }
    preferences = preferences.normalized();

    // Do not remove the only recovery surface while a window is still hidden.
    if let Some(handle) = current
        .hidden
        .filter(|_| !preferences.show_icon || !preferences.keep_running)
    {
        if !matches!(
            handle.update(cx, |_, window, _| platform::set_hidden(window, false)),
            Ok(true)
        ) {
            tracing::warn!(
                "Could not reveal a hidden Shellumi window before changing tray settings"
            );
            return;
        }
        cx.global_mut::<TrayState>().hidden = None;
    }
    cx.global_mut::<TrayState>().saving = true;
    cx.refresh_windows();
    let task = cx.background_executor().spawn(async move {
        crate::data_path::prepare_parent(&path)?;
        let json = serde_json::to_string(&preferences).map_err(|error| error.to_string())?;
        crate::data_path::write_durable_file(&path, &json)
    });
    cx.spawn(async move |app, cx| {
        let saved = task.await;
        let _ = cx.update(|cx| {
            let state = cx.global_mut::<TrayState>();
            state.saving = false;
            if saved.is_ok() {
                state.preferences = preferences;
                refresh_native(cx);
            } else {
                tracing::warn!("Could not save Shellumi tray preferences");
                let _ = app.update(cx, |app, cx| {
                    app.desktop.message = Some("Could not save system tray preferences.".into());
                    cx.notify();
                });
            }
            cx.refresh_windows();
        });
    })
    .detach();
}

pub(crate) fn hide_last_window(window: &Window, cx: &mut Context<Shellumi>) -> bool {
    let Some(state) = cx.try_global::<TrayState>() else {
        return false;
    };
    let id = window.window_handle().window_id();
    // In a GPUI window update the current handle may temporarily be absent.
    // Count only other windows. A setup or recovery window is still a window.
    let another_window = cx.windows().iter().any(|handle| handle.window_id() != id);
    let supported = CAN_HIDE && !state.saving && state.hidden.is_none();
    let icon_ready = supported
        && state
            .native
            .as_ref()
            .is_some_and(platform::StatusIcon::ready_to_hide);
    if !state.preferences.should_hide(icon_ready, another_window) {
        return false;
    }
    if !platform::set_hidden(window, true) {
        tracing::warn!("Could not hide the last Shellumi window; continuing normal close");
        return false;
    }
    let hidden = window.window_handle();
    let state = cx.global_mut::<TrayState>();
    state.hide_generation = state.hide_generation.wrapping_add(1);
    state.hidden = Some(hidden);
    let generation = state.hide_generation;
    watch_hidden_window(hidden, generation, cx);
    tracing::debug!("Kept the final Shellumi window in the status area");
    true
}

// The tray can disappear after a successful hide (for example Explorer
// restarts). Never leave a running window without a way back.
fn watch_hidden_window(hidden: AnyWindowHandle, generation: u64, cx: &mut App) {
    cx.spawn(async move |cx| loop {
        cx.background_executor()
            .timer(std::time::Duration::from_secs(3))
            .await;
        let done = cx
            .update(|cx| {
                let Some(state) = cx.try_global::<TrayState>() else {
                    return true;
                };
                if state.hidden != Some(hidden) || state.hide_generation != generation {
                    return true;
                }
                if state
                    .native
                    .as_ref()
                    .is_some_and(platform::StatusIcon::ready_to_hide)
                {
                    return false;
                }
                tracing::warn!("System tray became unavailable; restoring the Shellumi window");
                show(cx);
                true
            })
            .unwrap_or(true);
        if done {
            break;
        }
    })
    .detach();
}

fn show(cx: &mut App) {
    let Some(state) = cx.try_global::<TrayState>() else {
        return;
    };
    if let Some(hidden) = state.hidden {
        let result = hidden.update(cx, |_, window, _| {
            if platform::set_hidden(window, false) {
                window.activate_window();
                true
            } else {
                false
            }
        });
        if matches!(result, Ok(true)) {
            cx.global_mut::<TrayState>().hidden = None;
            cx.activate(true);
            return;
        }
        if result.is_ok() {
            tracing::warn!("Could not reveal the hidden Shellumi window");
            return;
        }
        cx.global_mut::<TrayState>().hidden = None;
    }
    if let Some(window) = cx.active_window().or_else(|| cx.windows().first().copied()) {
        let _ = window.update(cx, |_, window, _| window.activate_window());
        cx.activate(true);
    } else if let Some(database) = cx.global::<TrayState>().database.clone() {
        // In particular, macOS stays alive with a tray icon even if close-to-tray
        // is off. Reopen through the regular storage path, without retained keys.
        let bounds =
            gpui::Bounds::centered(None, gpui::size(gpui::px(1440.0), gpui::px(900.0)), cx);
        if cx
            .open_window(
                crate::ui::window_chrome::shellumi_window_options("Shellumi — Personal", bounds),
                |window, cx| {
                    let view = cx.new(|cx| Shellumi::new(Some(database), window, cx));
                    view.update(cx, |app, cx| app.start_storage(false, cx));
                    view
                },
            )
            .is_ok()
        {
            cx.activate(true);
        } else {
            tracing::warn!("Could not reopen Shellumi from its tray menu");
        }
    }
}

/// All explicit Quit entry points share this check. Unlike Close Window, a
/// confirmed discard resumes checking every window before actually quitting.
pub(crate) fn request_quit(cx: &mut App) {
    for handle in cx
        .windows()
        .iter()
        .filter_map(|handle| handle.downcast::<Shellumi>())
    {
        let hidden = cx
            .try_global::<TrayState>()
            .and_then(|state| state.hidden)
            .is_some_and(|hidden| hidden.window_id() == AnyWindowHandle::from(handle).window_id());
        let Some(revealed) = handle
            .update(cx, |app, window, cx| {
                if !app.inspector_coordinator.is_dirty() {
                    return None;
                }
                let revealed = hidden && platform::set_hidden(window, false);
                window.activate_window();
                app.inspector_coordinator
                    .request_navigation(crate::ui::inspector::NavigationRequest::QuitApplication);
                cx.notify();
                Some(revealed)
            })
            .unwrap_or_default()
        else {
            continue;
        };
        if revealed {
            cx.global_mut::<TrayState>().hidden = None;
        }
        // Never skip the dirty guard even if the native surface could not be revealed.
        return;
    }
    cx.quit();
}

#[cfg(any(target_os = "linux", target_os = "macos", target_os = "windows"))]
mod platform {
    use super::{MenuAction, Window};
    use tray_icon::menu::{Menu, MenuEvent, MenuItem};

    const SHOW: &str = "shellumi-tray-show";
    const QUIT: &str = "shellumi-tray-quit";

    pub(super) struct StatusIcon(tray_icon::TrayIcon);

    impl StatusIcon {
        pub(super) fn new() -> Result<Self, Box<dyn std::error::Error>> {
            let icon = image::load_from_memory(include_bytes!(
                "../../../resources/icon_pack/icons/32/regular/shellumi_logo.png"
            ))?
            .into_rgba8();
            let (width, height) = icon.dimensions();
            let icon = tray_icon::Icon::from_rgba(icon.into_raw(), width, height)?;
            let menu = Menu::new();
            menu.append(&MenuItem::with_id(SHOW, "Show Shellumi", true, None))?;
            menu.append(&MenuItem::with_id(QUIT, "Quit Shellumi", true, None))?;
            Ok(Self(
                tray_icon::TrayIconBuilder::new()
                    .with_icon(icon)
                    .with_tooltip("Shellumi")
                    .with_menu(Box::new(menu))
                    .build()?,
            ))
        }

        pub(super) fn ready_to_hide(&self) -> bool {
            // Merely constructing a tray object is insufficient on Windows when
            // Explorer has no shell. Require the registered icon geometry.
            self.0.rect().is_some()
        }
    }

    pub(super) fn listen(sender: async_channel::Sender<MenuAction>) {
        MenuEvent::set_event_handler(Some(std::sync::Arc::new(move |event: MenuEvent| {
            let action = match event.id().as_ref() {
                SHOW => MenuAction::Show,
                QUIT => MenuAction::Quit,
                _ => return,
            };
            let _ = sender.try_send(action);
        })));
    }

    #[cfg(target_os = "windows")]
    pub(super) fn set_hidden(window: &Window, hidden: bool) -> bool {
        use raw_window_handle::{HasWindowHandle, RawWindowHandle};
        use windows_sys::Win32::UI::WindowsAndMessaging::{
            IsWindow, IsWindowVisible, ShowWindow, SW_HIDE, SW_SHOW,
        };
        let Ok(handle) = HasWindowHandle::window_handle(window) else {
            return false;
        };
        let RawWindowHandle::Win32(handle) = handle.as_raw() else {
            return false;
        };
        let hwnd = handle.hwnd.get() as windows_sys::Win32::Foundation::HWND;
        // SAFETY: GPUI owns a live HWND for the duration of this call. The native
        // show/hide operation never destroys its window or sends a close action.
        unsafe {
            if IsWindow(hwnd) == 0 {
                return false;
            }
            ShowWindow(hwnd, if hidden { SW_HIDE } else { SW_SHOW });
            (IsWindowVisible(hwnd) == 0) == hidden
        }
    }

    #[cfg(target_os = "macos")]
    pub(super) fn set_hidden(window: &Window, hidden: bool) -> bool {
        use objc2_app_kit::NSView;
        use raw_window_handle::{HasWindowHandle, RawWindowHandle};
        let Ok(handle) = HasWindowHandle::window_handle(window) else {
            return false;
        };
        let RawWindowHandle::AppKit(handle) = handle.as_raw() else {
            return false;
        };
        // SAFETY: GPUI provides the live NSView for this borrow, and menu and
        // close actions are dispatched on the AppKit main thread.
        let view = unsafe { handle.ns_view.cast::<NSView>().as_ref() };
        let Some(native) = view.window() else {
            return false;
        };
        if hidden {
            native.orderOut(None);
        } else {
            native.makeKeyAndOrderFront(None);
        }
        native.isVisible() != hidden
    }

    #[cfg(target_os = "linux")]
    pub(super) fn set_hidden(_: &Window, _: bool) -> bool {
        // GPUI 0.2.2 cannot reliably hide and re-show a Wayland toplevel.
        false
    }
}

#[cfg(not(any(target_os = "linux", target_os = "macos", target_os = "windows")))]
mod platform {
    use super::{MenuAction, Window};
    pub(super) struct StatusIcon;
    impl StatusIcon {
        pub(super) fn new() -> Result<Self, Box<dyn std::error::Error>> {
            Err("Unsupported platform".into())
        }
        pub(super) fn ready_to_hide(&self) -> bool {
            false
        }
    }
    pub(super) fn listen(_: async_channel::Sender<MenuAction>) {}
    pub(super) fn set_hidden(_: &Window, _: bool) -> bool {
        false
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn closing_requires_both_opt_ins_and_the_last_window_with_a_working_icon() {
        for show_icon in [false, true] {
            for keep_running in [false, true] {
                for icon_ready in [false, true] {
                    for another_window in [false, true] {
                        let preferences = TrayPreferences {
                            show_icon,
                            keep_running,
                        };
                        assert_eq!(
                            preferences.should_hide(icon_ready, another_window),
                            show_icon && keep_running && icon_ready && !another_window
                        );
                    }
                }
            }
        }
    }

    #[test]
    fn tray_defaults_off_and_icon_disable_clears_background_preference() {
        let default = TrayPreferences::default();
        assert!(!default.show_icon && !default.keep_running);
        let invalid = TrayPreferences {
            show_icon: false,
            keep_running: true,
        };
        assert!(!invalid.normalized().keep_running);
        let backwards_compatible: TrayPreferences = serde_json::from_str("{}").unwrap();
        assert!(!backwards_compatible.keep_running && !backwards_compatible.show_icon);
    }
}
