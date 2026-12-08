use super::*;
use gpui::{size, Bounds, StyledText, TextLayout, WindowBounds, WindowOptions};

const SHORT: &str = "Lab gateway";
const LONG: &str = "Branch gateway with a long display name that must stay on a single line";

#[derive(Default)]
struct HostGridFixture(Vec<TextLayout>);

impl Render for HostGridFixture {
    fn render(&mut self, _window: &mut Window, _cx: &mut Context<Self>) -> impl IntoElement {
        self.0.clear();
        let mut grid = div().size_full().flex().flex_wrap().items_start().gap_3();
        for (idx, name) in [SHORT, LONG].into_iter().enumerate() {
            let name_text = StyledText::new(name);
            self.0.push(name_text.layout().clone());
            grid = grid.child(
                div()
                    .w(px(302.0))
                    .h(px(64.0))
                    .border_1()
                    .p_3()
                    .flex()
                    .items_center()
                    .gap_3()
                    .child(
                        div()
                            .size(px(38.0))
                            .flex_shrink_0()
                            .child(crate::ui::icon::render_icon("os_linux", false, 30.0)),
                    )
                    .child(host_grid_caption(
                        idx as i64,
                        name.into(),
                        name_text,
                        "ssh, lab".into(),
                    ))
                    .child(div().size(px(32.0)).flex_shrink_0()),
            );
        }
        grid
    }
}

pub fn verify_host_grid_labels(cx: &mut App) {
    let handle = cx
        .open_window(
            WindowOptions {
                window_bounds: Some(WindowBounds::Windowed(Bounds::centered(
                    None,
                    size(px(640.0), px(180.0)),
                    cx,
                ))),
                ..Default::default()
            },
            |_, cx| cx.new(|_| HostGridFixture::default()),
        )
        .unwrap();
    cx.update_window(handle.into(), |_, window, cx| window.draw(cx).clear())
        .unwrap();
    handle
        .update(cx, |fixture, window, _| {
            assert_eq!(fixture.0.len(), 2);
            let short = &fixture.0[0];
            let first = short.position_for_index(0).expect("first host name glyph");
            let last = short
                .position_for_index(SHORT.len() - 1)
                .expect("last host name glyph, not just an ellipsis");
            assert!(last.x > first.x && last.x < short.bounds().right());
            assert_eq!(first.y, last.y);

            let long = &fixture.0[1];
            let first = long.position_for_index(0).expect("first long name glyph");
            let last = long
                .position_for_index(LONG.len() - 1)
                .expect("the long name stays intact before clipping");
            assert_eq!(first.y, last.y, "a long title must not wrap");
            assert!(last.x > first.x + px(150.0));
            window.remove_window();
        })
        .unwrap();
}

type ToolbarBounds = [[Option<Bounds<gpui::Pixels>>; 2]; 2];

#[derive(Default)]
struct InventoryToolbarFixture {
    bounds: std::rc::Rc<std::cell::RefCell<ToolbarBounds>>,
}

impl Render for InventoryToolbarFixture {
    fn render(&mut self, _: &mut Window, _: &mut Context<Self>) -> impl IntoElement {
        let mut app = div().size_full().flex().flex_col();
        for (row, width) in [640.0, 320.0].into_iter().enumerate() {
            let marker = |index: usize, width: f32| {
                let all_bounds = self.bounds.clone();
                gpui::canvas(
                    move |bounds, _, _| all_bounds.borrow_mut()[row][index] = Some(bounds),
                    |_, (), _, _| {},
                )
                .w(px(width))
                .h(px(32.0))
            };
            app = app.child(div().w(px(width)).child(inventory_toolbar(
                ("test-inventory-toolbar", row),
                marker(0, 200.0),
                marker(1, 116.0),
            )));
        }
        app
    }
}

pub fn verify_inventory_toolbar_layout(cx: &mut App) {
    let handle = cx
        .open_window(
            WindowOptions {
                window_bounds: Some(WindowBounds::Windowed(Bounds::centered(
                    None,
                    size(px(700.0), px(260.0)),
                    cx,
                ))),
                ..Default::default()
            },
            |_, cx| cx.new(|_| InventoryToolbarFixture::default()),
        )
        .unwrap();
    cx.update_window(handle.into(), |_, window, cx| window.draw(cx).clear())
        .unwrap();
    handle
        .update(cx, |fixture, window, _| {
            let [[left, right], [narrow_left, narrow_right]] =
                fixture.bounds.borrow().map(|row| row.map(Option::unwrap));
            assert_eq!(left.origin.y, right.origin.y);
            assert!(left.right() + px(100.0) < right.origin.x);
            assert_eq!(left.origin.x, narrow_left.origin.x);
            assert!(narrow_left.bottom() <= narrow_right.origin.y);
            // The width drops by 320px; the right edge tracks that change.
            assert_eq!(right.right() - narrow_right.right(), px(320.0));
            window.remove_window();
        })
        .unwrap();
}
