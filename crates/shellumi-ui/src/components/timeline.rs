//! Compact keyboard- and pointer-accessible playback timeline.
use gpui::{
    canvas, div, prelude::*, px, relative, App, Bounds, CursorStyle, Div, FocusHandle, MouseButton,
    Pixels, Stateful, Window,
};
use std::{cell::Cell, rc::Rc};

#[derive(Clone, Copy)]
pub enum TimelineAction {
    Seek(f32),
    SkipSeconds(f64),
    TogglePlayback,
}

fn fraction_at(x: Pixels, bounds: Bounds<Pixels>) -> Option<f32> {
    let width = f32::from(bounds.size.width);
    let offset = f32::from(x - bounds.origin.x);
    (width.is_finite() && width > 0.0 && offset.is_finite())
        .then(|| (offset / width).clamp(0.0, 1.0))
}

pub fn playback_timeline(
    progress: f32,
    focus: FocusHandle,
    on_action: impl Fn(&TimelineAction, &mut Window, &mut App) + 'static,
) -> Stateful<Div> {
    use crate::theme::{accent_blue, separator};

    let bounds = Rc::new(Cell::new(None));
    let measure = Rc::clone(&bounds);
    let action = Rc::new(on_action);
    let pointer_action = Rc::clone(&action);
    let pointer_focus = focus.clone();
    let progress = if progress.is_finite() {
        progress.clamp(0.0, 1.0)
    } else {
        0.0
    };

    div()
        .id("playback-timeline")
        .track_focus(&focus)
        .w_full()
        .h_5()
        .flex_shrink_0()
        .px_2()
        .flex()
        .items_center()
        .rounded_md()
        .border_1()
        .border_color(gpui::transparent_black())
        .focus(|s| s.border_color(accent_blue()))
        .cursor(CursorStyle::PointingHand)
        .on_mouse_down(MouseButton::Left, move |event, window, cx| {
            if let Some(fraction) = bounds
                .get()
                .and_then(|bounds| fraction_at(event.position.x, bounds))
            {
                window.focus(&pointer_focus);
                pointer_action(&TimelineAction::Seek(fraction), window, cx);
                cx.stop_propagation();
            }
        })
        .on_key_down(move |event, window, cx| {
            if event.keystroke.modifiers.control
                || event.keystroke.modifiers.platform
                || event.keystroke.modifiers.alt
            {
                return;
            }
            let action_kind = match event.keystroke.key.as_str() {
                "left" => TimelineAction::SkipSeconds(-5.0),
                "right" => TimelineAction::SkipSeconds(5.0),
                "home" => TimelineAction::Seek(0.0),
                "end" => TimelineAction::Seek(1.0),
                "space" => TimelineAction::TogglePlayback,
                _ => return,
            };
            action(&action_kind, window, cx);
            cx.stop_propagation();
        })
        .child(
            div()
                .relative()
                .w_full()
                .h_1()
                .rounded_full()
                .bg(separator())
                .child(
                    canvas(
                        move |bounds, _, _| measure.set(Some(bounds)),
                        |_, (), _, _| {},
                    )
                    .absolute()
                    .inset_0(),
                )
                .child(
                    div()
                        .h_full()
                        .w(relative(progress))
                        .rounded_full()
                        .bg(accent_blue()),
                )
                .child(
                    div()
                        .absolute()
                        .left(relative(progress))
                        .top(px(-3.0))
                        .ml(px(-5.0))
                        .size(px(10.0))
                        .rounded_full()
                        .bg(accent_blue()),
                ),
        )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn timeline_pointer_targets_the_measured_track_and_clamps_edges() {
        let bounds = Bounds {
            origin: gpui::point(px(20.), px(9.)),
            size: gpui::size(px(200.), px(4.)),
        };
        assert_eq!(fraction_at(px(70.), bounds), Some(0.25));
        assert_eq!(fraction_at(px(12.), bounds), Some(0.));
        assert_eq!(fraction_at(px(999.), bounds), Some(1.));
        assert_eq!(
            fraction_at(
                px(20.),
                Bounds {
                    size: gpui::size(px(0.), px(4.)),
                    ..bounds
                }
            ),
            None
        );
    }
}
