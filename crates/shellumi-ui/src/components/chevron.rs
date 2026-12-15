//! Font-independent disclosure indicator.
use gpui::{canvas, point, prelude::*, px, PathBuilder, Rgba};

pub fn down(color: Rgba) -> impl IntoElement {
    canvas(
        |_, _, _| {},
        move |bounds, _, window, _| {
            let mut stroke = PathBuilder::stroke(px(1.5));
            let at = |x, y| bounds.origin + point(px(x), px(y));
            stroke.move_to(at(2.0, 4.0));
            stroke.line_to(at(6.0, 8.0));
            stroke.line_to(at(10.0, 4.0));
            if let Ok(path) = stroke.build() {
                window.paint_path(path, color);
            }
        },
    )
    .size(px(12.0))
}
