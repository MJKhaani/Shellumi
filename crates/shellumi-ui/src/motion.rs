//! Short, opt-out-capable motion for shared presentation surfaces.
use gpui::{Animation, AnimationExt, AnyElement, ElementId, Hsla, IntoElement, Styled};
use std::time::Duration;

/// An immediate, non-layout-changing entrance. Only wrap a surface that
/// appears on an intentional transition; use a stable ID for its lifetime.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Entrance {
    Popover,
    Inspector,
    Notice,
    Wizard,
    Inventory,
}

impl Entrance {
    fn duration(self) -> Duration {
        Duration::from_millis(match self {
            Self::Popover => 155,
            Self::Inspector => 185,
            Self::Notice => 145,
            Self::Wizard => 180,
            Self::Inventory => 205,
        })
    }

    fn opacity(self, progress: f32) -> f32 {
        let start = match self {
            Self::Popover | Self::Notice => 0.58,
            Self::Inspector | Self::Wizard => 0.62,
            Self::Inventory => 0.50,
        };
        start + (1.0 - start) * progress.clamp(0.0, 1.0)
    }
}

// A quadratic ease-out gives the early frames enough contrast to be visible
// at ordinary refresh rates. Quintic easing reached near-full opacity almost
// immediately, making the intended motion hard to see.
fn entrance_ease(progress: f32) -> f32 {
    let remaining = 1.0 - progress.clamp(0.0, 1.0);
    1.0 - remaining * remaining
}

pub fn enter<E>(element: E, id: impl Into<ElementId>, enabled: bool, kind: Entrance) -> AnyElement
where
    E: Styled + IntoElement + 'static,
{
    if !enabled {
        return element.into_any_element();
    }
    element
        .with_animation(
            id,
            Animation::new(kind.duration()).with_easing(entrance_ease),
            move |element, progress| element.opacity(kind.opacity(progress)),
        )
        .into_any_element()
}

/// Animate only the decorative selection indicator, not the label, button or
/// content. This can only run while the specific item is selected.
pub fn selection<E>(element: E, id: impl Into<ElementId>, enabled: bool, color: Hsla) -> AnyElement
where
    E: Styled + IntoElement + 'static,
{
    if !enabled {
        return element.bg(color).into_any_element();
    }
    element
        .with_animation(
            id,
            Animation::new(Duration::from_millis(150)).with_easing(entrance_ease),
            move |element, progress| element.bg(color.opacity(0.35 + 0.65 * progress)),
        )
        .into_any_element()
}

/// A non-interactive veil from the previous surface color. Only this
/// decoration changes its ID, so focus and scroll state survive the preview.
pub fn theme_transition(id: impl Into<ElementId>, previous_surface: gpui::Rgba) -> AnyElement {
    gpui::div()
        .absolute()
        .inset_0()
        .bg(previous_surface)
        .with_animation(
            id,
            Animation::new(Entrance::Wizard.duration()).with_easing(entrance_ease),
            |veil, progress| veil.opacity(0.32 * (1.0 - progress)),
        )
        .into_any_element()
}

pub const NOTICE_EXIT: Duration = Duration::from_millis(90);

/// Exiting notices must be decorative: no focus or dismiss handlers.
pub fn notice_exit<E>(element: E, id: impl Into<ElementId>) -> AnyElement
where
    E: Styled + IntoElement + 'static,
{
    element
        .with_animation(id, Animation::new(NOTICE_EXIT), |element, progress| {
            element.opacity(1.0 - progress.clamp(0.0, 1.0))
        })
        .into_any_element()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn motion_finishes_opaque_without_long_or_invisible_entrances() {
        for kind in [
            Entrance::Popover,
            Entrance::Inspector,
            Entrance::Notice,
            Entrance::Wizard,
            Entrance::Inventory,
        ] {
            assert!(kind.duration() <= Duration::from_millis(220));
            assert!(kind.opacity(0.0) >= 0.5);
            assert!(kind.opacity(0.5) > kind.opacity(0.0));
            assert_eq!(kind.opacity(1.0), 1.0);
        }
    }

    #[test]
    fn inventory_motion_remains_visible_through_early_frames() {
        let opacity = |progress| Entrance::Inventory.opacity(entrance_ease(progress));
        assert!(opacity(0.25) < 0.75);
        assert!(opacity(0.5) > opacity(0.25));
        assert_eq!(opacity(1.0), 1.0);
    }
}
