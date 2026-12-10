//! Interlocking navigation segments. The same geometry drives paint and pointer input.

use std::{cell::Cell, rc::Rc};

use gpui::{
    canvas, div, point, prelude::*, px, App, Bounds, ClickEvent, Div, ElementId, FocusHandle,
    MouseButton, PathBuilder, Pixels, Point, SharedString, Stateful, Window,
};

use super::button::AppTooltip;
use crate::theme::{rgb, ShellumiTheme};

const TIP: f32 = 9.0;
const HEIGHT: f32 = 26.0;

#[derive(Clone, Copy)]
struct SegmentShape {
    bounds: Bounds<Pixels>,
    first: bool,
}

impl SegmentShape {
    fn contains(self, p: Point<Pixels>) -> bool {
        let b = self.bounds;
        if p.y < b.top() || p.y >= b.bottom() || b.size.height <= px(0.0) {
            return false;
        }
        // Adjacent shapes share the same diagonal. Assign the seam to the
        // next segment, so a click is never offered to two destinations.
        let t = ((p.y - b.top()) / b.size.height - 0.5).abs();
        let inset = px(TIP * (1.0 - t * 2.0));
        let left = b.left() + if self.first { px(0.0) } else { inset };
        let right = b.right() - px(TIP) + inset;
        p.x >= left && p.x < right
    }

    fn paint(self, window: &mut Window, fill: gpui::Rgba, focused: bool) {
        let b = self.bounds;
        let mid_y = b.center().y;
        let mut points = vec![
            b.origin,
            point(b.right() - px(TIP), b.top()),
            point(b.right(), mid_y),
            point(b.right() - px(TIP), b.bottom()),
            b.bottom_left(),
        ];
        if !self.first {
            points.push(point(b.left() + px(TIP), mid_y));
        }
        let mut path = PathBuilder::fill();
        path.add_polygon(&points, true);
        if let Ok(path) = path.build() {
            window.paint_path(path, fill);
        }
        let mut edge = PathBuilder::stroke(px(1.0));
        if focused {
            edge.add_polygon(&points, true);
        } else {
            edge.add_polygon(&points[1..4], false);
        }
        if let Ok(edge) = edge.build() {
            let token = if focused {
                ShellumiTheme::ACCENT_BLUE
            } else {
                ShellumiTheme::BORDER
            };
            window.paint_path(edge, rgb(token));
        }
    }
}

struct SegmentState {
    focus: FocusHandle,
    hovered: bool,
    pressed: bool,
}

/// Use inside a flex row with no horizontal gap. Each tip fills the following notch.
pub fn path_segment(
    id: impl Into<ElementId>,
    label: SharedString,
    first: bool,
    current: bool,
    window: &mut Window,
    cx: &mut App,
    navigate: impl Fn(&ClickEvent, &mut Window, &mut App) + 'static,
) -> Stateful<Div> {
    let id = id.into();
    let state = window.use_keyed_state(id.clone(), cx, |_, cx| SegmentState {
        focus: cx.focus_handle().tab_stop(true),
        hovered: false,
        pressed: false,
    });
    let focus = state.read(cx).focus.clone();
    let hit_shape = Rc::new(Cell::new(None::<SegmentShape>));
    let set_shape = hit_shape.clone();
    let paint_state = state.clone();
    let label_tip = label.clone();
    let base = if current {
        ShellumiTheme::SURFACE_ACTIVE
    } else {
        ShellumiTheme::SURFACE
    };
    let mut segment = div()
        .id(id)
        .relative()
        .h(px(HEIGHT))
        .flex_shrink_0()
        .pl(px(if first { 10.0 } else { TIP + 10.0 }))
        .pr(px(TIP + 10.0))
        .when(!first, |s| s.ml(px(-TIP)))
        .flex()
        .items_center()
        .text_xs()
        .font_weight(if current {
            gpui::FontWeight::SEMIBOLD
        } else {
            gpui::FontWeight::MEDIUM
        })
        .text_color(rgb(ShellumiTheme::TEXT_PRIMARY))
        .child(
            canvas(
                move |bounds, _, _| {
                    let shape = SegmentShape { bounds, first };
                    set_shape.set(Some(shape));
                    shape
                },
                move |_, shape, window, cx| {
                    let state = paint_state.read(cx);
                    let fill = if state.hovered && state.pressed {
                        if current {
                            ShellumiTheme::SURFACE_HOVER
                        } else {
                            ShellumiTheme::SURFACE_ACTIVE
                        }
                    } else if state.hovered {
                        if current {
                            ShellumiTheme::INPUT_BG
                        } else {
                            ShellumiTheme::SURFACE_HOVER
                        }
                    } else {
                        base
                    };
                    shape.paint(
                        window,
                        rgb(fill),
                        !current && state.focus.is_focused(window),
                    );
                },
            )
            .absolute()
            .inset_0(),
        )
        .child(
            div()
                .id("path-segment-label")
                .max_w(px(152.0))
                .truncate()
                .tooltip(move |_, cx| cx.new(|_| AppTooltip(label_tip.clone())).into())
                .child(label),
        );
    if !current {
        segment = segment.track_focus(&focus);
    }
    let move_shape = hit_shape.clone();
    let move_state = state.clone();
    let exit_state = state.clone();
    let down_shape = hit_shape.clone();
    let down_state = state.clone();
    let up_state = state.clone();
    segment
        .when(!current && state.read(cx).hovered, |s| s.cursor_pointer())
        .on_mouse_move(move |ev, window, cx| {
            let inside = move_shape
                .get()
                .is_some_and(|shape| shape.contains(ev.position));
            move_state.update(cx, |state, _| {
                if state.hovered != inside {
                    state.hovered = inside;
                    window.refresh();
                }
            });
        })
        .on_hover(move |inside, window, cx| {
            if !inside {
                exit_state.update(cx, |state, _| {
                    if state.hovered {
                        state.hovered = false;
                        window.refresh();
                    }
                });
            }
        })
        .on_mouse_down(MouseButton::Left, move |ev, window, cx| {
            if down_shape
                .get()
                .is_some_and(|shape| shape.contains(ev.position))
            {
                down_state.update(cx, |state, _| {
                    state.hovered = true;
                    state.pressed = true;
                    window.refresh();
                });
            }
        })
        .on_mouse_up(MouseButton::Left, move |_, window, cx| {
            release(&up_state, window, cx)
        })
        .on_mouse_up_out(MouseButton::Left, move |_, window, cx| {
            release(&state, window, cx)
        })
        .when(!current, |s| {
            s.on_click(move |event, window, cx| {
                let valid = match event {
                    ClickEvent::Mouse(click) => hit_shape.get().is_some_and(|shape| {
                        shape.contains(click.down.position) && shape.contains(click.up.position)
                    }),
                    ClickEvent::Keyboard(_) => true,
                };
                if valid {
                    window.focus(&focus);
                    navigate(event, window, cx);
                }
            })
        })
}

fn release(state: &gpui::Entity<SegmentState>, window: &mut Window, cx: &mut App) {
    state.update(cx, |state, _| {
        if state.pressed {
            state.pressed = false;
            window.refresh();
        }
    });
}

#[cfg(test)]
mod tests {
    use super::*;
    use gpui::size;

    #[test]
    fn interlocking_segments_have_one_owner_along_the_diagonal() {
        let first = SegmentShape {
            bounds: Bounds::new(point(px(0.0), px(0.0)), size(px(90.0), px(HEIGHT))),
            first: true,
        };
        let second = SegmentShape {
            bounds: Bounds::new(point(px(90.0 - TIP), px(0.0)), size(px(88.0), px(HEIGHT))),
            first: false,
        };
        for y in 0..26 {
            for x in 81..90 {
                let p = point(px(x as f32), px(y as f32));
                assert_ne!(first.contains(p), second.contains(p), "{x},{y}");
            }
        }
        assert!(first.contains(point(px(86.0), px(13.0))));
        assert!(second.contains(point(px(86.0), px(1.0))));
        assert!(!second.contains(point(second.bounds.right() - px(1.0), px(1.0))));
    }
}
