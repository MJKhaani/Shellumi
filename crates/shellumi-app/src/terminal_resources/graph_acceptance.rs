use super::*;
use gpui::{size, App, AppContext, Bounds, Pixels, Render, Window, WindowBounds, WindowOptions};
use std::cell::RefCell;

thread_local! {
    static LINE_PROBE: RefCell<Option<Vec<Pixels>>> = const { RefCell::new(None) };
}

pub(super) fn record_stroke(width: Pixels) {
    LINE_PROBE.with_borrow_mut(|probe| {
        if let Some(probe) = probe {
            probe.push(width);
        }
    });
}

struct ResourceGraphFixture;

impl Render for ResourceGraphFixture {
    fn render(&mut self, _window: &mut Window, _cx: &mut Context<Self>) -> impl gpui::IntoElement {
        div().size_full().p_6().child(terminal_resources_preview())
    }
}

/// Verify all three graph slots actually paint a continuous path at equal widths.
pub fn verify_terminal_resource_line_graphs(cx: &mut App) {
    let handle = cx
        .open_window(
            WindowOptions {
                window_bounds: Some(WindowBounds::Windowed(Bounds::centered(
                    None,
                    size(px(600.0), px(160.0)),
                    cx,
                ))),
                ..Default::default()
            },
            |_, cx| cx.new(|_| ResourceGraphFixture),
        )
        .unwrap();
    let widths = cx
        .update_window(handle.into(), |_, window, cx| {
            LINE_PROBE.with_borrow_mut(|probe| *probe = Some(Vec::new()));
            window.draw(cx).clear();
            LINE_PROBE.with_borrow_mut(|probe| probe.take().unwrap())
        })
        .unwrap();
    assert_eq!(widths.len(), 3, "one connected stroke per populated metric");
    assert!(widths[0] > px(30.0), "leave usable width for each graph");
    assert!(widths
        .iter()
        .all(|width| (*width - widths[0]).abs() <= px(1.0)));
    handle
        .update(cx, |_, window, _| window.remove_window())
        .unwrap();
}
