use super::*;
use gpui::{size, App, AppContext, Bounds, Pixels, Window, WindowBounds, WindowOptions};
use std::cell::RefCell;

#[derive(Clone, Copy, Debug, PartialEq)]
pub(super) struct Stroke {
    pub(super) base: Bounds<Pixels>,
    pub(super) halo: Option<Bounds<Pixels>>,
}

thread_local! {
    // Enabled only while this opt-in native fixture draws a frame.
    static FRAME_PROBE: RefCell<Option<Vec<Stroke>>> = const { RefCell::new(None) };
}

pub(super) fn record_stroke(stroke: Stroke) {
    FRAME_PROBE.with_borrow_mut(|probe| {
        if let Some(probe) = probe {
            probe.push(stroke);
        }
    });
}

struct LogoFixture(u128);

impl Render for LogoFixture {
    fn render(&mut self, _window: &mut Window, _cx: &mut Context<Self>) -> impl IntoElement {
        div()
            .size_full()
            .flex()
            .items_center()
            .gap_8()
            .p_6()
            .children(
                [(1, "os_macos", 22.0), (2, "os_linux", 30.0)].map(|(id, logo, side)| {
                    heartbeat_icon(
                        id,
                        Reachability::Reply,
                        Pulse::Fixture(self.0),
                        side,
                        crate::ui::icon::render_icon(logo, false, side),
                    )
                }),
            )
    }
}

/// Drive the actual GPUI logo overlay painter at four known phases.
pub fn verify_host_logo_heartbeat(cx: &mut App) {
    let handle = cx
        .open_window(
            WindowOptions {
                window_bounds: Some(WindowBounds::Windowed(Bounds::centered(
                    None,
                    size(px(280.0), px(150.0)),
                    cx,
                ))),
                ..Default::default()
            },
            |_, cx| cx.new(|_| LogoFixture(0)),
        )
        .unwrap();
    let mut probe = |phase| {
        handle
            .update(cx, |fixture, _, cx| {
                fixture.0 = phase;
                cx.notify();
            })
            .unwrap();
        cx.update_window(handle.into(), |_, window, cx| {
            FRAME_PROBE.with_borrow_mut(|frames| *frames = Some(Vec::new()));
            window.draw(cx).clear();
            FRAME_PROBE.with_borrow_mut(|frames| frames.take().unwrap())
        })
        .unwrap()
    };
    let onset = probe(0);
    let expansion = probe(220);
    let second_beat = probe(SECOND_BEAT_START_MS);
    let rest = probe(SECOND_BEAT_START_MS + SECOND_BEAT_MS);
    for frame in [&onset, &expansion, &second_beat, &rest] {
        assert_eq!(frame.len(), 2, "both logos must paint a frame");
        assert_eq!(frame[0].base.size, size(px(25.0), px(25.0)));
        assert_eq!(frame[1].base.size, size(px(33.0), px(33.0)));
    }
    for i in 0..2 {
        assert_eq!(
            onset[i].base, expansion[i].base,
            "halo must not move the logo"
        );
        assert!(expansion[i].halo.unwrap().size.width > onset[i].halo.unwrap().size.width);
        assert!(second_beat[i].halo.unwrap().size.width < expansion[i].halo.unwrap().size.width);
        assert!(rest[i].halo.is_none());
    }
    handle
        .update(cx, |_, window, _| window.remove_window())
        .unwrap();
}
