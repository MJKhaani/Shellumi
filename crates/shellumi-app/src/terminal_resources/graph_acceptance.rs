use super::*;
use crate::ui::terminal_chrome::terminal_pane_toolbar;
use gpui::{size, App, AppContext, Bounds, Pixels, Render, Window, WindowBounds, WindowOptions};
use shellumi_ui::components::{
    action_icon::ActionIcon,
    button::{AppButton, ButtonVariant},
};
use std::cell::RefCell;

#[derive(Default)]
struct ToolbarProbe {
    graphs: Vec<Bounds<Pixels>>,
    actions: Vec<Bounds<Pixels>>,
}

thread_local! {
    static LINE_PROBE: RefCell<Option<ToolbarProbe>> = const { RefCell::new(None) };
}

pub(super) fn record_stroke(plot: Bounds<Pixels>) {
    LINE_PROBE.with_borrow_mut(|probe| {
        if let Some(probe) = probe {
            probe.graphs.push(plot);
        }
    });
}

struct ResourceGraphFixture;

impl Render for ResourceGraphFixture {
    fn render(&mut self, _window: &mut Window, _cx: &mut Context<Self>) -> impl gpui::IntoElement {
        let mut view = div().size_full().p_3().flex().flex_col().gap_2();
        for (row, width) in [560.0, 340.0].into_iter().enumerate() {
            let action_bounds = gpui::canvas(
                |bounds, _, _| {
                    LINE_PROBE.with_borrow_mut(|probe| {
                        if let Some(probe) = probe {
                            probe.actions.push(bounds);
                        }
                    });
                },
                |_, (), _, _| {},
            )
            .absolute()
            .inset_0();
            let actions = div()
                .relative()
                .flex()
                .flex_shrink_0()
                .gap_1()
                .child(AppButton::compact_toolbar(
                    ("fixture-search", row),
                    ActionIcon::Help.render(),
                    "Search",
                    ButtonVariant::Secondary,
                    false,
                ))
                .child(AppButton::compact_toolbar(
                    ("fixture-close", row),
                    ActionIcon::Close.render(),
                    "Close",
                    ButtonVariant::Secondary,
                    false,
                ))
                .child(action_bounds);
            view =
                view.child(div().w(px(width)).child(
                    terminal_pane_toolbar(Some(terminal_resources_preview())).child(actions),
                ));
        }
        view
    }
}

/// Verify all three live graph slots share one row with actions and paint
/// equal-width line paths even when space on that row is limited.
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
    let probe = cx
        .update_window(handle.into(), |_, window, cx| {
            LINE_PROBE.with_borrow_mut(|probe| *probe = Some(ToolbarProbe::default()));
            window.draw(cx).clear();
            LINE_PROBE.with_borrow_mut(|probe| probe.take().unwrap())
        })
        .unwrap();
    assert_eq!(probe.graphs.len(), 6, "one stroke per populated metric");
    assert_eq!(probe.actions.len(), 2);
    for (plots, actions) in probe.graphs.as_chunks::<3>().0.iter().zip(probe.actions) {
        let expected = plots[0].size.width;
        assert!(expected > px(14.0), "leave usable width for each graph");
        for plot in plots {
            assert!((plot.size.width - expected).abs() <= px(1.0));
            assert!(
                plot.right() <= actions.left(),
                "actions must not overlap plots"
            );
            assert!(
                plot.top() >= actions.top() && plot.bottom() <= actions.bottom(),
                "graphs and controls must share the same row"
            );
        }
    }
    handle
        .update(cx, |_, window, _| window.remove_window())
        .unwrap();
}
