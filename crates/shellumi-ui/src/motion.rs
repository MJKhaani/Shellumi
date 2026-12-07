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
}

impl Entrance {
    fn duration(self) -> Duration {
        Duration::from_millis(match self {
            Self::Popover => 110,
            Self::Inspector => 150,
            Self::Notice => 120,
            Self::Wizard => 160,
        })
    }

    fn opacity(self, progress: f32) -> f32 {
        let start = match self {
            Self::Popover | Self::Notice => 0.60,
            Self::Inspector | Self::Wizard => 0.72,
        };
        start + (1.0 - start) * progress.clamp(0.0, 1.0)
    }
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
            Animation::new(kind.duration()).with_easing(gpui::ease_out_quint()),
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
            Animation::new(Duration::from_millis(95)).with_easing(gpui::ease_out_quint()),
            move |element, progress| element.bg(color.opacity(0.35 + 0.65 * progress)),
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
        ] {
            assert!(kind.duration() <= Duration::from_millis(170));
            assert!(kind.opacity(0.0) >= 0.6);
            assert!(kind.opacity(0.5) > kind.opacity(0.0));
            assert_eq!(kind.opacity(1.0), 1.0);
        }
    }
}
