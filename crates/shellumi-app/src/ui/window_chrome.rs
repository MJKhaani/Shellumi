//! Cross-platform window chrome, titlebar options, and client fallback controls.
//!
//! macOS uses a transparent titlebar with native traffic lights.
//! Workspace windows request integrated client-side controls on Windows and Linux.
//! Compositor-provided decorations remain the Linux fallback; wizard windows
//! retain their native decorations.

#[cfg(any(target_os = "macos", test))]
use gpui::point;
use gpui::{
    div, prelude::*, px, size, Bounds, Context, FontWeight, MouseButton, ParentElement, Pixels,
    SharedString, Styled, TitlebarOptions, Window, WindowBounds, WindowControlArea, WindowOptions,
};
#[cfg(not(target_os = "macos"))]
use gpui::{Decorations, WindowDecorations};

use crate::theme::{rgb, MacTheme};
use crate::ui::layout::{MIN_WINDOW_HEIGHT, MIN_WINDOW_WIDTH};
use crate::Shellumi;

/// Active window decoration mode for the current window.
#[allow(dead_code)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ChromeMode {
    /// macOS transparent titlebar with native traffic lights.
    MacTransparent,
    /// Native OS-decorated window (Windows / Linux with server-side decorations).
    NativeDecorated,
    /// Client-side fallback controls (only when compositor forces `Decorations::Client`).
    ClientFallback,
}

/// The workspace bar already has normal edge padding; only actual traffic
/// lights require a second inset.
fn workspace_traffic_light_inset(mode: ChromeMode, is_fullscreen: bool) -> f32 {
    if mode == ChromeMode::MacTransparent && !is_fullscreen {
        80.0
    } else {
        0.0
    }
}

/// Measured chrome space consumed inside the top bar.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct ChromeMetrics {
    pub mode: ChromeMode,
    /// Logical px reserved on the left edge of the top bar (e.g. macOS traffic lights).
    pub left_reserved_width: f32,
    /// Logical px reserved on the right edge of the top bar (e.g. CSD window buttons).
    pub right_reserved_width: f32,
    pub is_fullscreen: bool,
}

impl ChromeMetrics {
    /// Compute chrome metrics from the live GPUI `Window`.
    pub fn from_window(window: &Window) -> Self {
        let is_fullscreen = window.is_fullscreen();
        #[cfg(target_os = "macos")]
        {
            // In macOS fullscreen the traffic lights live in the auto-hiding menu bar,
            // so reserving 80px in the top bar would leave a phantom gap.
            Self {
                mode: ChromeMode::MacTransparent,
                left_reserved_width: if is_fullscreen { 12.0 } else { 80.0 },
                right_reserved_width: 0.0,
                is_fullscreen,
            }
        }
        #[cfg(not(target_os = "macos"))]
        {
            if is_fullscreen {
                return Self {
                    mode: ChromeMode::NativeDecorated,
                    left_reserved_width: 12.0,
                    right_reserved_width: 0.0,
                    is_fullscreen,
                };
            }
            match window.window_decorations() {
                Decorations::Server => Self {
                    mode: ChromeMode::NativeDecorated,
                    left_reserved_width: 12.0,
                    right_reserved_width: 0.0,
                    is_fullscreen,
                },
                Decorations::Client { .. } => {
                    let controls = window.window_controls();
                    let mut btn_count = 1usize; // close is always present
                    if controls.minimize {
                        btn_count += 1;
                    }
                    if controls.maximize {
                        btn_count += 1;
                    }
                    Self {
                        mode: ChromeMode::ClientFallback,
                        left_reserved_width: 12.0,
                        right_reserved_width: (btn_count as f32) * 32.0 + 8.0,
                        is_fullscreen,
                    }
                }
            }
        }
    }

    /// Workspace metrics: Windows transparent titlebars use our hit-test controls.
    pub fn for_workspace(window: &Window) -> Self {
        #[cfg(target_os = "windows")]
        if !window.is_fullscreen() && !native_workspace_chrome() {
            return Self {
                mode: ChromeMode::ClientFallback,
                left_reserved_width: 0.0,
                right_reserved_width: 104.0,
                is_fullscreen: false,
            };
        }
        let mut metrics = Self::from_window(window);
        metrics.left_reserved_width =
            workspace_traffic_light_inset(metrics.mode, metrics.is_fullscreen);
        metrics
    }

    /// Total horizontal chrome width consumed inside the top bar.
    pub fn total_reserved_width(&self) -> f32 {
        self.left_reserved_width + self.right_reserved_width
    }
}

/// Build platform-appropriate `TitlebarOptions`.
pub fn shellumi_titlebar(title: SharedString) -> TitlebarOptions {
    #[cfg(target_os = "macos")]
    {
        TitlebarOptions {
            title: Some(title),
            appears_transparent: true,
            traffic_light_position: Some(point(px(14.0), px(14.0))),
        }
    }
    #[cfg(not(target_os = "macos"))]
    {
        TitlebarOptions {
            title: Some(title),
            appears_transparent: false,
            traffic_light_position: None,
        }
    }
}

/// Request native workspace decorations as a recovery option on Windows/Linux.
#[cfg(not(target_os = "macos"))]
fn native_workspace_chrome() -> bool {
    std::env::var_os("SHELLUMI_NATIVE_CHROME").is_some_and(|value| value == "1")
}

/// Unified `WindowOptions` factory for Shellumi workspace windows.
pub fn shellumi_window_options(
    title: impl Into<SharedString>,
    bounds: Bounds<Pixels>,
) -> WindowOptions {
    #[cfg(target_os = "macos")]
    let window_decorations = None;
    #[cfg(not(target_os = "macos"))]
    let window_decorations = Some(if native_workspace_chrome() {
        WindowDecorations::Server
    } else {
        WindowDecorations::Client
    });
    let titlebar = shellumi_titlebar(title.into());
    #[cfg(target_os = "windows")]
    let titlebar = TitlebarOptions {
        appears_transparent: !native_workspace_chrome(),
        ..titlebar
    };

    WindowOptions {
        window_bounds: Some(WindowBounds::Windowed(bounds)),
        window_min_size: Some(size(px(MIN_WINDOW_WIDTH), px(MIN_WINDOW_HEIGHT))),
        titlebar: Some(titlebar),
        window_decorations,
        app_id: Some("dev.shellumi.app".to_string()),
        ..Default::default()
    }
}

/// Render client-side window control buttons *only* when `ChromeMode::ClientFallback` is active.
pub(crate) fn render_client_window_controls(
    window: &Window,
    cx: &mut Context<Shellumi>,
) -> Option<gpui::Div> {
    let metrics = ChromeMetrics::for_workspace(window);
    if metrics.mode != ChromeMode::ClientFallback {
        return None;
    }

    let controls = window.window_controls();
    let is_maximized = window.is_maximized();
    let mut row = div().flex().items_center().gap_1().ml_2().flex_shrink_0();

    if cfg!(target_os = "windows") || controls.minimize {
        row = row.child(
            div()
                .id("chrome-minimize-btn")
                .window_control_area(WindowControlArea::Min)
                .w(px(28.0))
                .h(px(26.0))
                .rounded_md()
                .flex()
                .items_center()
                .justify_center()
                .text_xs()
                .text_color(rgb(MacTheme::TEXT_SECONDARY))
                .cursor_pointer()
                .hover(|s| {
                    s.bg(rgb(MacTheme::SURFACE_HOVER))
                        .text_color(rgb(MacTheme::TEXT_PRIMARY))
                })
                .on_click(|_, window, _| {
                    window.minimize_window();
                })
                .child("—"),
        );
    }

    if cfg!(target_os = "windows") || controls.maximize {
        row = row.child(
            div()
                .id("chrome-maximize-btn")
                .window_control_area(WindowControlArea::Max)
                .w(px(28.0))
                .h(px(26.0))
                .rounded_md()
                .flex()
                .items_center()
                .justify_center()
                .text_xs()
                .text_color(rgb(MacTheme::TEXT_SECONDARY))
                .cursor_pointer()
                .hover(|s| {
                    s.bg(rgb(MacTheme::SURFACE_HOVER))
                        .text_color(rgb(MacTheme::TEXT_PRIMARY))
                })
                .when(!cfg!(target_os = "windows"), |button| {
                    // On Windows, GPUI maps this hit target to HTMAXBUTTON and
                    // consumes the corresponding non-client events. Its native
                    // handler toggles both directions and exposes Snap Layouts.
                    // An extra zoom_window() would queue another maximize.
                    button.on_click(|_, window, _| window.zoom_window())
                })
                .child(if is_maximized { "❐" } else { "□" }),
        );
    }

    row = row.child(
        div()
            .id("chrome-close-btn")
            .window_control_area(WindowControlArea::Close)
            .w(px(28.0))
            .h(px(26.0))
            .rounded_md()
            .flex()
            .items_center()
            .justify_center()
            .text_xs()
            .font_weight(FontWeight::MEDIUM)
            .text_color(rgb(MacTheme::TEXT_SECONDARY))
            .cursor_pointer()
            .hover(|s| s.bg(rgb(MacTheme::DANGER)).text_color(rgb(0xffffff)))
            .on_click(cx.listener(|app, _, window, cx| {
                if app.handle_window_close_request(window, cx) {
                    app.approved_close_once = true;
                    window.remove_window();
                }
            }))
            .child("✕"),
    );

    Some(row)
}

/// Client-area titlebar gestures don't use the Windows native caption button.
/// GPUI's Windows zoom_window() only maximizes, so choose the native system
/// command explicitly and let Windows restore its original placement.
#[cfg(target_os = "windows")]
fn toggle_windows_workspace_size(window: &Window) {
    use raw_window_handle::{HasWindowHandle, RawWindowHandle};
    use windows_sys::Win32::UI::WindowsAndMessaging::{PostMessageW, WM_SYSCOMMAND};

    let Ok(handle) = HasWindowHandle::window_handle(window) else {
        return;
    };
    let RawWindowHandle::Win32(handle) = handle.as_raw() else {
        return;
    };
    let hwnd = handle.hwnd.get() as windows_sys::Win32::Foundation::HWND;
    let command = windows_workspace_size_command(window.is_maximized());
    // The handle comes from this live GPUI window. Post instead of reentering
    // its procedure during input dispatch.
    if unsafe { PostMessageW(hwnd, WM_SYSCOMMAND, command as usize, 0) } == 0 {
        tracing::warn!("Unable to queue native window maximize or restore");
    }
}

#[cfg(target_os = "windows")]
fn windows_workspace_size_command(is_maximized: bool) -> u32 {
    use windows_sys::Win32::UI::WindowsAndMessaging::{SC_MAXIMIZE, SC_RESTORE};
    if is_maximized {
        SC_RESTORE
    } else {
        SC_MAXIMIZE
    }
}

/// Associate the executable's embedded icon with each native workspace window.
#[cfg(target_os = "windows")]
pub(crate) fn set_windows_app_icon(window: &Window) {
    use raw_window_handle::{HasWindowHandle, RawWindowHandle};
    use windows_sys::Win32::{
        System::LibraryLoader::GetModuleHandleW,
        UI::WindowsAndMessaging::{LoadIconW, SendMessageW, ICON_BIG, ICON_SMALL, WM_SETICON},
    };

    let Ok(handle) = HasWindowHandle::window_handle(window) else {
        return;
    };
    let RawWindowHandle::Win32(handle) = handle.as_raw() else {
        return;
    };
    let hwnd = handle.hwnd.get() as windows_sys::Win32::Foundation::HWND;
    // LoadIconW returns a shared resource handle owned by the system.
    // The executable's resource ID 1 is compiled by build.rs.
    unsafe {
        let module = GetModuleHandleW(std::ptr::null());
        if module.is_null() {
            tracing::warn!("Unable to locate the application module for window icon");
            return;
        }
        // MAKEINTRESOURCEW encodes an integer resource ID, not a dereferenceable pointer.
        let icon = LoadIconW(module, std::ptr::without_provenance::<u16>(1));
        if icon.is_null() {
            tracing::warn!("Unable to load embedded application icon");
            return;
        }
        SendMessageW(hwnd, WM_SETICON, ICON_BIG as usize, icon as isize);
        SendMessageW(hwnd, WM_SETICON, ICON_SMALL as usize, icon as isize);
    }
}

/// GPUI 0.2.2 does not implement start_window_move on Windows. Queue the
/// native move command from a client-area grip rather than rely on that no-op
/// or re-enter GPUI's window procedure from a mouse event.
#[cfg(target_os = "windows")]
fn start_windows_move(window: &Window) {
    use raw_window_handle::{HasWindowHandle, RawWindowHandle};
    use windows_sys::Win32::UI::{
        Input::KeyboardAndMouse::ReleaseCapture,
        WindowsAndMessaging::{PostMessageW, HTCAPTION, SC_MOVE, WM_SYSCOMMAND},
    };

    let Ok(handle) = HasWindowHandle::window_handle(window) else {
        return;
    };
    let RawWindowHandle::Win32(handle) = handle.as_raw() else {
        return;
    };
    let hwnd = handle.hwnd.get() as windows_sys::Win32::Foundation::HWND;
    // The borrowed HWND belongs to the current GPUI window. Posting rather
    // than sending avoids entering the native modal move loop inside GPUI.
    unsafe {
        ReleaseCapture();
        if PostMessageW(hwnd, WM_SYSCOMMAND, (SC_MOVE | HTCAPTION) as usize, 0) == 0 {
            tracing::warn!("Unable to queue native window move");
        }
    }
}

/// Only noninteractive grips can initiate caption gestures.
pub(crate) fn configure_topbar_drag(
    bar: gpui::Stateful<gpui::Div>,
    chrome: ChromeMetrics,
    cx: &mut Context<Shellumi>,
) -> gpui::Stateful<gpui::Div> {
    #[cfg(not(any(target_os = "linux", target_os = "windows")))]
    let _ = cx;
    if chrome.is_fullscreen || chrome.mode == ChromeMode::NativeDecorated {
        return bar;
    }

    #[cfg(not(target_os = "windows"))]
    let bar = bar.window_control_area(WindowControlArea::Drag);
    #[cfg(target_os = "macos")]
    let bar = bar.on_mouse_down(MouseButton::Left, |event, window, _| {
        if event.click_count == 2 {
            window.titlebar_double_click();
        }
    });
    #[cfg(any(target_os = "linux", target_os = "windows"))]
    let bar = bar
        .on_mouse_down(
            MouseButton::Left,
            cx.listener(|app, event: &gpui::MouseDownEvent, window, _| {
                app.chrome_drag_start = None;
                if event.click_count == 2 {
                    #[cfg(target_os = "windows")]
                    toggle_windows_workspace_size(window);
                    #[cfg(target_os = "linux")]
                    window.zoom_window();
                } else if event.click_count == 1 {
                    app.chrome_drag_start = Some(event.position);
                }
            }),
        )
        .on_mouse_move(cx.listener(|app, event: &gpui::MouseMoveEvent, window, _| {
            if event.pressed_button != Some(MouseButton::Left) {
                app.chrome_drag_start = None;
            } else if app
                .chrome_drag_start
                .is_some_and(|start| caption_drag_threshold_reached(start, event.position))
            {
                app.chrome_drag_start = None;
                #[cfg(target_os = "windows")]
                start_windows_move(window);
                #[cfg(target_os = "linux")]
                window.start_window_move();
            }
        }))
        .on_mouse_up(
            MouseButton::Left,
            cx.listener(|app, _, _, _| app.chrome_drag_start = None),
        )
        .on_mouse_up_out(
            MouseButton::Left,
            cx.listener(|app, _, _, _| app.chrome_drag_start = None),
        );
    bar
}

#[cfg(any(target_os = "linux", target_os = "windows", test))]
fn caption_drag_threshold_reached(start: gpui::Point<Pixels>, now: gpui::Point<Pixels>) -> bool {
    // Starting a compositor move on mouse-down consumes a plain click. Leave
    // stationary clicks for double-click detection on both X11 and Wayland.
    (now.x - start.x).abs().max((now.y - start.y).abs()) >= px(4.0)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn workspace_inset_is_only_for_visible_mac_traffic_lights() {
        assert_eq!(
            workspace_traffic_light_inset(ChromeMode::MacTransparent, false),
            80.0
        );
        for mode in [
            ChromeMode::MacTransparent,
            ChromeMode::NativeDecorated,
            ChromeMode::ClientFallback,
        ] {
            assert_eq!(workspace_traffic_light_inset(mode, true), 0.0);
        }
        assert_eq!(
            workspace_traffic_light_inset(ChromeMode::NativeDecorated, false),
            0.0
        );
        assert_eq!(
            workspace_traffic_light_inset(ChromeMode::ClientFallback, false),
            0.0
        );
    }

    #[test]
    fn caption_drag_needs_motion_so_clicks_remain_available() {
        let start = point(px(40.0), px(20.0));
        assert!(!caption_drag_threshold_reached(start, start));
        assert!(!caption_drag_threshold_reached(
            start,
            point(px(43.0), px(22.0))
        ));
        assert!(caption_drag_threshold_reached(
            start,
            point(px(40.0), px(16.0))
        ));
    }

    #[cfg(target_os = "windows")]
    #[test]
    fn windows_titlebar_gestures_toggle_the_native_size_command() {
        use windows_sys::Win32::UI::WindowsAndMessaging::{SC_MAXIMIZE, SC_RESTORE};
        assert_eq!(windows_workspace_size_command(false), SC_MAXIMIZE);
        assert_eq!(windows_workspace_size_command(true), SC_RESTORE);
    }

    #[test]
    fn test_window_options_enforces_minimum_size_and_platform_titlebar() {
        let bounds = Bounds::new(point(px(0.0), px(0.0)), size(px(1440.0), px(900.0)));
        let opts = shellumi_window_options("Shellumi — Personal", bounds);
        assert_eq!(
            opts.window_min_size,
            Some(size(px(MIN_WINDOW_WIDTH), px(MIN_WINDOW_HEIGHT)))
        );
        let titlebar = opts.titlebar.expect("titlebar options must be set");
        assert_eq!(
            titlebar.title.as_ref().map(|s| s.as_ref()),
            Some("Shellumi — Personal")
        );
        #[cfg(target_os = "macos")]
        {
            assert!(titlebar.appears_transparent);
            assert!(titlebar.traffic_light_position.is_some());
        }
        #[cfg(not(target_os = "macos"))]
        {
            assert_eq!(
                titlebar.appears_transparent,
                cfg!(target_os = "windows") && !native_workspace_chrome()
            );
            assert!(titlebar.traffic_light_position.is_none());
            assert_eq!(
                opts.window_decorations,
                Some(if native_workspace_chrome() {
                    WindowDecorations::Server
                } else {
                    WindowDecorations::Client
                })
            );
        }
    }
}
