//! Theme-aware range input with a local drag preview and one commit per gesture.
use std::{cell::Cell, rc::Rc};

use gpui::{
    canvas, div, fill, point, prelude::*, px, size, App, Bounds, DispatchPhase, ElementId,
    FocusHandle, HitboxBehavior, MouseButton, MouseDownEvent, MouseMoveEvent, MouseUpEvent, Window,
};

use crate::theme::{accent_blue, rgb, text_secondary, ShellumiTheme};

type Change = Rc<dyn Fn(u16, &mut Window, &mut App)>;

#[derive(IntoElement)]
pub struct RangeSlider {
    id: ElementId,
    value: u16,
    maximum: u16,
    muted: bool,
    change: Change,
}

impl RangeSlider {
    pub fn new(
        id: impl Into<ElementId>,
        value: u16,
        maximum: u16,
        muted: bool,
        change: impl Fn(u16, &mut Window, &mut App) + 'static,
    ) -> Self {
        Self {
            id: id.into(),
            value: value.min(maximum),
            maximum,
            muted,
            change: Rc::new(change),
        }
    }
}

struct SliderState {
    preview: Rc<Cell<Option<u16>>>,
    focus: FocusHandle,
}

fn value_at_fraction(fraction: f32, maximum: u16) -> u16 {
    (fraction.clamp(0.0, 1.0) * f32::from(maximum)).round() as u16
}

impl RenderOnce for RangeSlider {
    fn render(self, window: &mut Window, cx: &mut App) -> impl IntoElement {
        let state = window.use_keyed_state(self.id.clone(), cx, |_, cx| SliderState {
            preview: Rc::new(Cell::new(None)),
            focus: cx.focus_handle().tab_stop(true),
        });
        let preview = state.read(cx).preview.clone();
        let focus = state.read(cx).focus.clone();
        let displayed_value = preview.get().unwrap_or(self.value);
        let keyboard_change = self.change.clone();
        let move_change = self.change;
        let maximum = self.maximum;
        let value = self.value;
        let color = if self.muted {
            rgb(ShellumiTheme::TEXT_TERTIARY)
        } else {
            accent_blue()
        };
        let rail_color = rgb(ShellumiTheme::SEPARATOR);
        let pointer_focus = focus.clone();
        div()
            .id(self.id)
            .min_w_0()
            .flex_1()
            .flex()
            .items_center()
            .gap_2()
            .rounded_sm()
            .border_1()
            .border_color(gpui::transparent_black())
            .focus(|style| style.border_color(accent_blue()))
            .track_focus(&focus)
            .on_key_down(move |event, window, cx| {
                let next = match event.keystroke.key.as_str() {
                    "left" | "down" => value.saturating_sub(5),
                    "right" | "up" => value.saturating_add(5).min(maximum),
                    "home" => 0,
                    "end" => maximum,
                    _ => return,
                };
                if event.keystroke.modifiers.modified() {
                    return;
                }
                if value != next {
                    keyboard_change(next, window, cx);
                }
                cx.stop_propagation();
            })
            .child(
                canvas(
                    |bounds, window, _| {
                        window.insert_hitbox(bounds, HitboxBehavior::BlockMouseExceptScroll)
                    },
                    move |bounds, hitbox, window, _| {
                        let track_start = bounds.origin.x + px(6.0);
                        let travel = (bounds.size.width - px(12.0)).max(px(1.0));
                        let mid_y = bounds.origin.y + bounds.size.height * 0.5;
                        let thumb =
                            travel * (f32::from(displayed_value) / f32::from(maximum.max(1)));
                        window.paint_quad(
                            fill(
                                Bounds::new(
                                    point(track_start, mid_y - px(2.0)),
                                    size(travel, px(4.0)),
                                ),
                                rail_color,
                            )
                            .corner_radii(px(2.0)),
                        );
                        if thumb > px(0.0) {
                            window.paint_quad(
                                fill(
                                    Bounds::new(
                                        point(track_start, mid_y - px(2.0)),
                                        size(thumb, px(4.0)),
                                    ),
                                    color,
                                )
                                .corner_radii(px(2.0)),
                            );
                        }
                        window.paint_quad(
                            fill(
                                Bounds::new(
                                    point(track_start + thumb - px(5.0), mid_y - px(5.0)),
                                    size(px(10.0), px(10.0)),
                                ),
                                color,
                            )
                            .corner_radii(px(5.0)),
                        );
                        window.set_cursor_style(gpui::CursorStyle::PointingHand, &hitbox);

                        let to_value = move |pointer_x| {
                            value_at_fraction(
                                f32::from(pointer_x - track_start) / f32::from(travel),
                                maximum,
                            )
                        };
                        let down = preview.clone();
                        let pointer_focus = pointer_focus.clone();
                        window.on_mouse_event(move |event: &MouseDownEvent, phase, window, cx| {
                            if phase == DispatchPhase::Bubble
                                && event.button == MouseButton::Left
                                && hitbox.is_hovered(window)
                            {
                                pointer_focus.focus(window);
                                down.set(Some(to_value(event.position.x)));
                                window.refresh();
                                cx.stop_propagation();
                            }
                        });
                        let dragging = preview.clone();
                        window.on_mouse_event(move |event: &MouseMoveEvent, phase, window, cx| {
                            if phase != DispatchPhase::Capture || dragging.get().is_none() {
                                return;
                            }
                            if event.pressed_button == Some(MouseButton::Left) {
                                dragging.set(Some(to_value(event.position.x)));
                                cx.stop_propagation();
                            } else {
                                dragging.set(None);
                            }
                            window.refresh();
                        });
                        let release = preview.clone();
                        let change = move_change.clone();
                        window.on_mouse_event(move |event: &MouseUpEvent, phase, window, cx| {
                            if phase == DispatchPhase::Capture
                                && event.button == MouseButton::Left
                                && release.take().is_some()
                            {
                                let next = to_value(event.position.x);
                                if next != value {
                                    change(next, window, cx);
                                }
                                window.refresh();
                                cx.stop_propagation();
                            }
                        });
                    },
                )
                .h(px(26.0))
                .flex_1(),
            )
            .child(
                div()
                    .w(px(36.0))
                    .flex_shrink_0()
                    .text_xs()
                    .text_color(text_secondary())
                    .child(format!("{displayed_value}%")),
            )
    }
}

#[cfg(test)]
mod tests {
    use super::value_at_fraction;

    #[test]
    fn slider_clamps_and_maps_both_volume_and_gain_ranges() {
        assert_eq!(value_at_fraction(-0.5, 100), 0);
        assert_eq!(value_at_fraction(0.79, 100), 79);
        assert_eq!(value_at_fraction(1.5, 100), 100);
        assert_eq!(value_at_fraction(0.50, 200), 100);
        assert_eq!(value_at_fraction(1.00, 200), 200);
    }
}
