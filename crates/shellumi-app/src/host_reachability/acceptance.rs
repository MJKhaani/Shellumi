use super::*;
use crate::{hosts_view::HostIconSize, ui::icon::IconName};
use gpui::{size, App, AppContext, Bounds, Pixels, Window, WindowBounds, WindowOptions};
use std::cell::RefCell;

#[derive(Clone, Copy, Debug, PartialEq)]
pub(super) struct Stroke {
    pub(super) base: Bounds<Pixels>,
    pub(super) color: Hsla,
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
                [
                    (1, Some("os_macos"), HostIconSize::List, Reachability::Reply),
                    (2, None, HostIconSize::List, Reachability::Reply),
                    (3, Some("os_linux"), HostIconSize::Grid, Reachability::Reply),
                    (4, None, HostIconSize::Grid, Reachability::Reply),
                    (5, None, HostIconSize::Grid, Reachability::NoReply),
                    (
                        6,
                        Some("os_macos"),
                        HostIconSize::Grid,
                        Reachability::Unchecked,
                    ),
                ]
                .map(|(id, logo, size, state)| {
                    size.slot(
                        heartbeat_icon(
                            id,
                            state,
                            Pulse::Fixture(self.0),
                            size.image_side(),
                            size.artwork(logo, IconName::Ssh),
                        )
                        .into_any_element(),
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
                    size(px(530.0), px(150.0)),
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
        assert_eq!(
            frame.len(),
            6,
            "both types of artwork and all status examples must paint"
        );
        assert_eq!(frame[0].base.size, size(px(25.0), px(25.0)));
        assert_eq!(frame[0].base.size, frame[1].base.size);
        assert_eq!(frame[2].base.size, size(px(33.0), px(33.0)));
        assert_eq!(frame[2].base.size, frame[3].base.size);
        assert!(frame[..4]
            .iter()
            .all(|stroke| stroke.color == frame[0].color));
        assert_ne!(frame[4].color, frame[0].color, "no reply is not a reply");
        assert_ne!(frame[5].color, frame[4].color, "unchecked is not no reply");
        assert!(frame[4..].iter().all(|stroke| stroke.halo.is_none()));
    }
    for i in 0..4 {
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
