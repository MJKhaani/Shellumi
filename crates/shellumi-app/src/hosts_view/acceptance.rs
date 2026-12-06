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
