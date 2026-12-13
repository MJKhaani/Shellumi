//! Graphical verification entry point built only for the fixture harness.

use super::*;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

#[cfg(target_os = "linux")]
#[path = "remote_desktop_harness_x11.rs"]
mod native_readback;

const WINDOW_TITLE: &str = "Shellumi VNC fixture";

/// Open the production workspace, start its VNC worker, and check scene submission.
pub fn verify_vnc_scene(port: u16) -> Result<(), String> {
    let result = Arc::new(Mutex::new(None));
    let graphical_result = Arc::clone(&result);
    gpui::Application::new()
        .with_assets(ShellumiAssetSource::new())
        .run(move |cx| {
            crate::text_input::bind_keys(cx);
            cx.activate(true);
            let bounds = Bounds::centered(None, size(px(820.0), px(600.0)), cx);
            let window = cx.open_window(
                gpui::WindowOptions {
                    window_bounds: Some(gpui::WindowBounds::Windowed(bounds)),
                    ..Default::default()
                },
                |window, cx| {
                    window.set_window_title(WINDOW_TITLE);
                    cx.new(|cx| {
                        let mut app = Shellumi::new(None, window, cx);
                        app.launch_quick_connect_remote_desktop(
                            RemoteDesktopProtocol::Vnc,
                            "127.0.0.1",
                            port,
                            None,
                            window,
                            cx,
                        );
                        app
                    })
                },
            );
            cx.spawn(async move |cx| {
                let outcome = match window {
                    Ok(window) => {
                        let result = connect_from_prompt(window, cx).await;
                        let result = match result {
                            Ok(()) => wait_for_fixture_scene(window, cx).await,
                            Err(error) => Err(error),
                        };
                        let result = match result {
                            Ok(()) => verify_overlay_viewport(window, cx).await,
                            Err(error) => Err(error),
                        };
                        result.and_then(|()| {
                            window
                                .update(cx, |app, window, cx| {
                                    let id = app.tabs.first().ok_or("Missing VNC fixture tab")?.id;
                                    // The side panel's Disconnect uses the production tab-close path.
                                    app.close_tab(id, window, cx);
                                    if app.tabs.iter().any(|tab| tab.id == id)
                                        || app.active_tab_idx.is_some()
                                        || app.inspector_coordinator.is_open()
                                        || app.rd_input_controllers.contains_key(&id)
                                        || app.rd_clipboard_brokers.contains_key(&id)
                                    {
                                        return Err("Disconnect did not close the fixture and release session state");
                                    }
                                    Ok(())
                                })
                                .map_err(|error| error.to_string())?
                                .map_err(str::to_owned)
                        })
                    }
                    Err(error) => Err(format!("GPUI window could not be opened: {error}")),
                };
                tracing::debug!(
                    success = outcome.is_ok(),
                    "Remote desktop graphical fixture completed"
                );
                if cfg!(target_os = "macos") {
                    // GPUI terminates the macOS executable from its event loop.
                    if outcome.is_ok() {
                        eprintln!("HARNESS_PASS name=gpui_remote_desktop_harness");
                    } else if let Err(error) = &outcome {
                        eprintln!("HARNESS_FAIL name=gpui_remote_desktop_harness: {error}");
                    }
                }
                *graphical_result.lock().expect("fixture result mutex") = Some(outcome);
                cx.update(|cx| cx.quit()).expect("quit graphical fixture");
            })
            .detach();
        });
    let outcome = result
        .lock()
        .expect("fixture result mutex")
        .take()
        .unwrap_or_else(|| Err("GPUI event loop returned before fixture verification".into()));
    outcome
}

async fn connect_from_prompt(
    window: gpui::WindowHandle<Shellumi>,
    cx: &mut gpui::AsyncApp,
) -> Result<(), String> {
    let deadline = Instant::now() + Duration::from_secs(5);
    #[cfg(target_os = "linux")]
    window
        .update(cx, |_, window, _| window.activate_window())
        .map_err(|error| error.to_string())?;
    loop {
        let has_focus = window
            .update(cx, |app, window, cx| {
                if cfg!(target_os = "linux") && !window.is_window_active() {
                    return false;
                }
                let Some(input) = app
                    .tabs
                    .first()
                    .and_then(|tab| tab.remote_desktop_state.as_ref())
                    .and_then(|desktop| desktop.password_input.as_ref())
                else {
                    return false;
                };
                input.read(cx).focus_handle(cx).is_focused(window)
            })
            .map_err(|error| error.to_string())?;
        if has_focus {
            gpui::AnyWindowHandle::from(window)
                .update(cx, |_, window, cx| {
                    let enter = gpui::Keystroke::parse("enter").expect("valid fixture key");
                    window.dispatch_keystroke(enter.clone(), cx);
                    window.dispatch_keystroke(enter, cx);
                })
                .map_err(|error| error.to_string())?;
            return Ok(());
        }
        if Instant::now() >= deadline {
            let active = window
                .update(cx, |_, window, _| window.is_window_active())
                .map_err(|error| error.to_string())?;
            return Err(format!(
                "The VNC prompt did not focus the password field (window_active={active})"
            ));
        }
        cx.background_executor()
            .timer(Duration::from_millis(25))
            .await;
    }
}

async fn wait_for_fixture_scene(
    window: gpui::WindowHandle<Shellumi>,
    cx: &mut gpui::AsyncApp,
) -> Result<(), String> {
    let deadline = Instant::now() + Duration::from_secs(15);
    loop {
        let observed = window
            .update(cx, |app, window, _| {
                let tab = app.tabs.first()?;
                let desktop = tab.remote_desktop_state.as_ref()?;
                if desktop.status == RemoteDesktopStatus::Error {
                    return Some(Err(desktop.error.clone().unwrap_or_default()));
                }
                let frame = desktop.framebuffer.as_ref()?;
                let viewport = app.rd_canvas_measurements.get(&tab.id)?;
                app.rd_canvas_submitted.get(&tab.id)?;
                let dimensions = (
                    f32::from(viewport.viewport.size.width),
                    f32::from(viewport.viewport.size.height),
                );
                Some(
                    if desktop.connection_generation == 1
                        && dimensions.0 > 2.0
                        && dimensions.1 > 2.0
                        && (frame.width, frame.height) == (2, 2)
                        && frame.pixels.as_ref()
                            == [255, 0, 0, 255, 0, 255, 0, 255, 0, 0, 255, 255, 0, 0, 0, 255]
                    {
                        Ok((viewport.viewport, window.scale_factor()))
                    } else {
                        Err(format!(
                            "Unexpected framebuffer or GPUI viewport {dimensions:?}"
                        ))
                    },
                )
            })
            .map_err(|error| error.to_string())?;
        if let Some(outcome) = observed {
            let (_viewport, _scale_factor) = outcome?;
            #[cfg(target_os = "linux")]
            {
                return cx
                    .background_executor()
                    .spawn(
                        async move { native_readback::verify_fit_pixels(_viewport, _scale_factor) },
                    )
                    .await;
            }
            #[cfg(not(target_os = "linux"))]
            return Ok(());
        }
        if Instant::now() >= deadline {
            let diagnostic = window.update(cx, |app, window, _| {
                app.tabs.first().and_then(|tab| {
                    tab.remote_desktop_state.as_ref().map(|state| {
                        format!("status={:?}, generation={}, snapshot={}, image={}, viewport={}, scene={}, window_active={}",
                            state.status, state.connection_generation, state.framebuffer.is_some(), state.render_image.is_some(),
                            app.rd_canvas_measurements.contains_key(&tab.id), app.rd_canvas_submitted.contains_key(&tab.id),
                            window.is_window_active())
                    })
                }).unwrap_or_else(|| "fixture tab closed".into())
            }).map_err(|error| error.to_string())?;
            return Err(format!(
                "Timed out waiting for VNC pixels and GPUI scene submission ({diagnostic})"
            ));
        }
        cx.background_executor()
            .timer(Duration::from_millis(25))
            .await;
    }
}

/// Exercise the production floating tools on a genuine VNC frame.
async fn verify_overlay_viewport(
    window: gpui::WindowHandle<Shellumi>,
    cx: &mut gpui::AsyncApp,
) -> Result<(), String> {
    use crate::ui::remote_desktop_session::RemoteDesktopTool;
    let capture = |app: &Shellumi| {
        let tab = app.tabs.get(app.active_tab_idx?)?;
        let rd = tab.remote_desktop_state.as_ref()?;
        let measurement = *app.rd_canvas_measurements.get(&tab.id)?;
        Some((
            measurement,
            rd.width,
            rd.height,
            rd.connection_generation,
            app.layout_epoch,
        ))
    };
    let before = window
        .update(cx, |app, _, _| capture(app))
        .map_err(|error| error.to_string())?
        .ok_or("Missing VNC geometry prior to opening side panel")?;
    for next in [
        Some(RemoteDesktopTool::Display),
        Some(RemoteDesktopTool::Input),
        Some(RemoteDesktopTool::Telemetry),
        None,
    ] {
        window
            .update(cx, |app, window, cx| {
                app.set_remote_desktop_tools(before.0.tab_id, next, window, cx)
            })
            .map_err(|error| error.to_string())?;
        gpui::AnyWindowHandle::from(window)
            .update(cx, |_, window, cx| window.draw(cx).clear())
            .map_err(|error| error.to_string())?;
        cx.background_executor()
            .timer(Duration::from_millis(50))
            .await;
        let (after, selected) = window
            .update(cx, |app, _, _| {
                let selected = app
                    .active_tab_idx
                    .and_then(|idx| app.tabs.get(idx))
                    .and_then(|tab| tab.remote_desktop_state.as_ref())
                    .and_then(|rd| rd.tools_tab);
                (capture(app), selected)
            })
            .map_err(|error| error.to_string())?;
        if selected != next {
            return Err("Remote desktop tools did not select the requested section".into());
        }
        if after != Some(before) {
            return Err(format!(
                "Remote desktop tools {next:?} changed the live viewport or session geometry"
            ));
        }
    }
    window
        .update(cx, |app, window, cx| {
            app.set_remote_desktop_tools(
                before.0.tab_id,
                Some(RemoteDesktopTool::Telemetry),
                window,
                cx,
            );
        })
        .map_err(|error| error.to_string())?;
    window
        .update(cx, |app, window, cx| {
            let bounds = before.0.viewport;
            let position = gpui::point(
                bounds.origin.x + bounds.size.width * 0.25,
                bounds.origin.y + bounds.size.height * 0.5,
            );
            let down = gpui::MouseDownEvent {
                button: gpui::MouseButton::Left,
                position,
                modifiers: gpui::Modifiers::default(),
                click_count: 1,
                first_mouse: false,
            };
            let up = gpui::MouseUpEvent {
                button: gpui::MouseButton::Left,
                position,
                modifiers: gpui::Modifiers::default(),
                click_count: 1,
            };
            app.remote_desktop_handle_mouse_down(before.0.tab_id, &down, window, cx);
            app.remote_desktop_handle_mouse_up(before.0.tab_id, &up, cx);
        })
        .map_err(|error| error.to_string())?;
    let dismissed = window
        .update(cx, |app, window, _| {
            let state = app
                .tabs
                .get(app.active_tab_idx?)?
                .remote_desktop_state
                .as_ref()?;
            let focused = app
                .rd_focus_handles
                .get(&before.0.tab_id)?
                .is_focused(window);
            Some(state.tools_tab.is_none() && focused)
        })
        .map_err(|error| error.to_string())?;
    if dismissed != Some(true) {
        return Err(
            "Clicking the visible desktop did not dismiss tools and restore canvas focus".into(),
        );
    }
    eprintln!("REMOTE_DESKTOP_CANVAS_CLICK_DISMISSED_TOOLS");
    eprintln!("REMOTE_DESKTOP_OVERLAY_VIEWPORT_UNCHANGED");
    Ok(())
}
