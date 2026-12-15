//! Scrollbar for an ordinary GPUI vertical scroll viewport.
use crate::theme::{accent_blue, rgb, ShellumiTheme};
use gpui::{
    canvas, div, fill, point, prelude::*, px, size, App, Bounds, CursorStyle, DispatchPhase, Div,
    ElementId, HitboxBehavior, MouseButton, MouseDownEvent, MouseMoveEvent, MouseUpEvent,
    ScrollHandle, Stateful, UniformListScrollHandle, Window,
};
use std::{cell::Cell, rc::Rc};

const MIN_THUMB: f32 = 24.0;

#[derive(Clone, Copy)]
struct Geometry {
    travel: f32,
    thumb_len: f32,
    thumb_top: f32,
    overflow: f32,
}

impl Geometry {
    fn new(track_len: f32, viewport_len: f32, overflow: f32, scroll_top: f32) -> Option<Self> {
        if !track_len.is_finite()
            || !viewport_len.is_finite()
            || !overflow.is_finite()
            || !scroll_top.is_finite()
            || track_len <= 0.0
            || viewport_len <= 0.0
            || overflow <= 0.0
        {
            return None;
        }
        // Leave a small amount of travel even when an unusually small viewport
        // or near-fitting content would give a nearly full-height thumb.
        let cap = track_len - (track_len * 0.25).min(2.0);
        let thumb_len =
            (track_len * viewport_len / (viewport_len + overflow)).clamp(MIN_THUMB.min(cap), cap);
        let travel = track_len - thumb_len;
        let thumb_top = (scroll_top / overflow).clamp(0.0, 1.0) * travel;
        Some(Self {
            travel,
            thumb_len,
            thumb_top,
            overflow,
        })
    }

    fn grab_offset(self, y: f32) -> f32 {
        if y >= self.thumb_top && y <= self.thumb_top + self.thumb_len {
            y - self.thumb_top
        } else {
            self.thumb_len / 2.0
        }
    }

    fn scroll_top(self, pointer_y: f32, grab_offset: f32) -> f32 {
        ((pointer_y - grab_offset) / self.travel).clamp(0.0, 1.0) * self.overflow
    }
}

#[derive(Default)]
struct ScrollbarState {
    scroll: ScrollHandle,
    grab_offset: Rc<Cell<Option<f32>>>,
}

/// Wrap a flexing vertical scroll viewport. This overlays its outer edge,
/// so the caller can keep a fixed content gutter and stable column widths.
pub fn with_vertical_scrollbar(
    id: impl Into<ElementId>,
    content: Stateful<Div>,
    window: &mut Window,
    cx: &mut App,
) -> Div {
    let state = window.use_keyed_state(id, cx, |_, _| ScrollbarState::default());
    let state = state.read(cx);
    let scroll = state.scroll.clone();
    scroll_viewport(
        content.track_scroll(&scroll),
        scroll,
        Rc::clone(&state.grab_offset),
    )
}

/// Add a scrollbar to a virtualized list without introducing a second
/// scroll viewport. Give the same list handle to the UniformList.
pub fn with_uniform_list_vertical_scrollbar(
    content: impl IntoElement,
    handle: &UniformListScrollHandle,
    grab_offset: Rc<Cell<Option<f32>>>,
) -> Div {
    let scroll = handle.0.borrow().base_handle.clone();
    scroll_viewport(content, scroll, grab_offset)
}

fn scroll_viewport(
    content: impl IntoElement,
    scroll: ScrollHandle,
    grab_offset: Rc<Cell<Option<f32>>>,
) -> Div {
    let paint_scroll = scroll.clone();
    let layout_grab = Rc::clone(&grab_offset);
    let rail = rgb(ShellumiTheme::SEPARATOR_SUBTLE);
    let resting_thumb = rgb(ShellumiTheme::TEXT_TERTIARY);
    let hovered_thumb = rgb(ShellumiTheme::TEXT_SECONDARY);
    let grabbed_thumb = accent_blue();

    let scrollbar = canvas(
        move |bounds, window, _| {
            let geometry = Geometry::new(
                f32::from(bounds.size.height),
                f32::from(paint_scroll.bounds().size.height),
                f32::from(paint_scroll.max_offset().height),
                -f32::from(paint_scroll.offset().y),
            );
            match geometry {
                Some(geometry) => Some((
                    geometry,
                    window.insert_hitbox(bounds, HitboxBehavior::BlockMouseExceptScroll),
                )),
                None => {
                    layout_grab.set(None);
                    None
                }
            }
        },
        {
            let scroll = scroll.clone();
            let grab_offset = Rc::clone(&grab_offset);
            move |bounds, measured: Option<(Geometry, gpui::Hitbox)>, window, _| {
                let Some((geometry, hitbox)) = measured else {
                    return;
                };
                let grabbed = grab_offset.get().is_some();
                let hovered = hitbox.is_hovered(window);
                let mid_x = bounds.origin.x + bounds.size.width * 0.5;
                let rail_bounds = Bounds::new(
                    point(mid_x - px(2.0), bounds.origin.y),
                    size(px(4.0), bounds.size.height),
                );
                let width = if hovered || grabbed { 8.0 } else { 6.0 };
                let thumb_bounds = Bounds::new(
                    point(
                        mid_x - px(width / 2.0),
                        bounds.origin.y + px(geometry.thumb_top),
                    ),
                    size(px(width), px(geometry.thumb_len)),
                );
                let color = if grabbed {
                    grabbed_thumb
                } else if hovered {
                    hovered_thumb
                } else {
                    resting_thumb
                };
                window.paint_quad(fill(rail_bounds, rail).corner_radii(px(2.0)));
                window.paint_quad(fill(thumb_bounds, color).corner_radii(px(width / 2.0)));
                window.set_cursor_style(
                    if grabbed {
                        CursorStyle::ClosedHand
                    } else {
                        CursorStyle::OpenHand
                    },
                    &hitbox,
                );

                let top = bounds.origin.y;
                let down_scroll = scroll.clone();
                let down_grab = Rc::clone(&grab_offset);
                let down_hitbox = hitbox.clone();
                window.on_mouse_event(move |event: &MouseDownEvent, phase, window, cx| {
                    if phase == DispatchPhase::Bubble
                        && event.button == MouseButton::Left
                        && down_hitbox.is_hovered(window)
                    {
                        let y = f32::from(event.position.y - top);
                        let anchor = geometry.grab_offset(y);
                        down_grab.set(Some(anchor));
                        set_scroll_top(&down_scroll, geometry.scroll_top(y, anchor));
                        window.refresh();
                        cx.stop_propagation();
                    }
                });

                let move_scroll = scroll.clone();
                let move_grab = Rc::clone(&grab_offset);
                window.on_mouse_event(move |event: &MouseMoveEvent, phase, window, cx| {
                    if phase != DispatchPhase::Capture {
                        return;
                    }
                    if let Some(anchor) = move_grab.get() {
                        if event.pressed_button == Some(MouseButton::Left) {
                            let y = f32::from(event.position.y - top);
                            set_scroll_top(&move_scroll, geometry.scroll_top(y, anchor));
                            cx.stop_propagation();
                        } else {
                            // A mouse release beyond the window can be missed.
                            move_grab.set(None);
                        }
                        window.refresh();
                    } else if hovered != hitbox.is_hovered(window) {
                        window.refresh();
                    }
                });

                let up_grab = Rc::clone(&grab_offset);
                window.on_mouse_event(move |event: &MouseUpEvent, phase, window, cx| {
                    if phase == DispatchPhase::Capture
                        && event.button == MouseButton::Left
                        && up_grab.take().is_some()
                    {
                        window.refresh();
                        cx.stop_propagation();
                    }
                });
            }
        },
    )
    .absolute()
    .top(px(6.0))
    .bottom(px(6.0))
    .right(px(3.0))
    .w(px(14.0));

    div()
        .relative()
        .flex()
        .flex_col()
        .flex_1()
        .min_w_0()
        .min_h_0()
        .child(content)
        .child(scrollbar)
}

fn set_scroll_top(scroll: &ScrollHandle, top: f32) {
    let mut offset = scroll.offset();
    offset.y = -px(top);
    scroll.set_offset(offset);
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn scrollbar_hides_when_no_vertical_scroll_is_possible() {
        assert!(Geometry::new(188., 200., 0., 0.).is_none());
        assert!(Geometry::new(0., 200., 100., 0.).is_none());
    }

    #[test]
    fn thumb_stays_readable_and_maps_both_drag_boundaries() {
        let geometry = Geometry::new(188., 200., 1200., 600.).unwrap();
        assert!((geometry.thumb_top - geometry.travel / 2.).abs() < 0.01);
        let grab = geometry.grab_offset(geometry.thumb_top + 4.);
        assert_eq!(grab, 4.);
        assert_eq!(geometry.scroll_top(-100., grab), 0.);
        assert_eq!(geometry.scroll_top(500., grab), 1200.);
        assert!((geometry.scroll_top(geometry.thumb_top + grab, grab) - 600.).abs() < 0.01);
        let long_list = Geometry::new(188., 200., 60_000., 60_000.).unwrap();
        assert_eq!(long_list.thumb_len, MIN_THUMB);
        assert_eq!(long_list.thumb_top, long_list.travel);
    }

    #[test]
    fn clicking_the_track_centers_the_thumb_and_short_tracks_are_safe() {
        let geometry = Geometry::new(188., 200., 100., 0.).unwrap();
        let y = 170.;
        assert_eq!(geometry.grab_offset(y), geometry.thumb_len / 2.);
        let almost_fits = Geometry::new(1., 13., 1., 0.).unwrap();
        assert!(almost_fits.travel > 0.);
        assert_eq!(almost_fits.scroll_top(100., almost_fits.thumb_len), 1.);
    }
}
