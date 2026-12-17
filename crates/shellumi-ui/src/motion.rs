//! Short, opt-out-capable motion for shared presentation surfaces.
use gpui::{
    div, px, relative, Animation, AnimationExt, AnyElement, ElementId, Hsla, IntoElement,
    ParentElement, Styled,
};
use std::time::{Duration, Instant};

/// An entrance that reserves the final layout slot. Only wrap a surface that
/// appears on an intentional transition; use a stable ID for its lifetime.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Entrance {
    Popover,
    Dialog,
    Section,
    Inspector,
    Notice,
    Wizard,
    Inventory,
}

impl Entrance {
    fn duration(self) -> Duration {
        Duration::from_millis(match self {
            Self::Popover => 165,
            Self::Dialog => 195,
            Self::Section => 175,
            Self::Inspector => 205,
            Self::Notice => 145,
            Self::Wizard => 195,
            Self::Inventory => 205,
        })
    }

    fn opacity(self, progress: f32) -> f32 {
        let start = match self {
            Self::Popover | Self::Notice => 0.58,
            Self::Inspector | Self::Wizard | Self::Dialog | Self::Section => 0.62,
            Self::Inventory => 0.50,
        };
        start + (1.0 - start) * progress.clamp(0.0, 1.0)
    }

    // Only offset surfaces with an unpositioned root. Anchored menus and
    // full-window inventories keep their bounds throughout the transition.
    fn offset(self, progress: f32) -> (f32, f32) {
        let remaining = 1.0 - progress.clamp(0.0, 1.0);
        match self {
            Self::Inspector => (12.0 * remaining, 0.0),
            Self::Dialog => (0.0, 10.0 * remaining),
            Self::Wizard => (0.0, 6.0 * remaining),
            Self::Section | Self::Inventory | Self::Popover | Self::Notice => (0.0, 0.0),
        }
    }
}

// Smoothstep keeps the change visible through the middle of a short
// transition, with zero velocity at the start and finish.
fn entrance_ease(progress: f32) -> f32 {
    let t = progress.clamp(0.0, 1.0);
    t * t * (3.0 - 2.0 * t)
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
            move |element, progress| {
                let (x, y) = kind.offset(progress);
                let element = element.opacity(kind.opacity(progress));
                if x != 0.0 {
                    element.relative().left(px(x))
                } else if y != 0.0 {
                    element.relative().top(px(y))
                } else {
                    element
                }
            },
        )
        .into_any_element()
}

#[derive(Clone, Copy)]
pub enum SelectionEdge {
    Leading,
    Bottom,
}

/// Grow the accent from the middle without moving the label or hit target.
/// The active background remains legible even while the pointer is hovering.
pub fn selection<E>(
    element: E,
    id: impl Into<ElementId>,
    enabled: bool,
    color: Hsla,
    edge: SelectionEdge,
) -> AnyElement
where
    E: Styled + ParentElement + IntoElement + 'static,
{
    let marker = div()
        .absolute()
        .rounded_full()
        .bg(crate::theme::accent_blue());
    let place = move |marker: gpui::Div, progress: f32| {
        let inset = relative(0.45 - 0.25 * progress);
        match edge {
            SelectionEdge::Leading => marker.left_0().w(px(3.0)).top(inset).bottom(inset),
            SelectionEdge::Bottom => marker.bottom_0().h(px(2.0)).left(inset).right(inset),
        }
    };
    let marker = if enabled {
        marker
            .with_animation(
                id,
                Animation::new(Duration::from_millis(175)).with_easing(entrance_ease),
                place,
            )
            .into_any_element()
    } else {
        place(marker, 1.0).into_any_element()
    };
    element
        .relative()
        .bg(color)
        .child(marker)
        .into_any_element()
}

/// Local to a mounted switch. The controller owns the actual boolean.
#[derive(Clone, Copy)]
pub(crate) struct ThumbMotion {
    from: f32,
    to: f32,
    started: Instant,
}

impl ThumbMotion {
    const DURATION: Duration = Duration::from_millis(145);

    pub(crate) fn new(checked: bool, now: Instant) -> Self {
        let to = if checked { 1.0 } else { 0.0 };
        Self {
            from: to,
            to,
            started: now,
        }
    }

    fn sample(self, now: Instant) -> f32 {
        let elapsed = now.saturating_duration_since(self.started);
        if elapsed >= Self::DURATION {
            return self.to;
        }
        let progress = entrance_ease(elapsed.as_secs_f32() / Self::DURATION.as_secs_f32());
        self.from + (self.to - self.from) * progress
    }

    pub(crate) fn advance(&mut self, checked: bool, now: Instant) -> (f32, bool) {
        let position = self.sample(now);
        let target = if checked { 1.0 } else { 0.0 };
        if self.to != target {
            self.from = position;
            self.to = target;
            self.started = now;
        }
        (position, position != self.to)
    }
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
    fn switches_start_settled_reverse_in_place_and_stop() {
        let start = Instant::now();
        let mut thumb = ThumbMotion::new(true, start);
        assert_eq!(thumb.advance(true, start), (1.0, false));
        assert_eq!(thumb.advance(false, start), (1.0, true));
        let mid = start + ThumbMotion::DURATION / 2;
        let (partial, running) = thumb.advance(false, mid);
        assert!(running && partial > 0.0 && partial < 1.0);
        assert_eq!(thumb.advance(true, mid), (partial, true));
        assert_eq!(
            thumb.advance(true, mid + ThumbMotion::DURATION),
            (1.0, false)
        );
    }

    #[test]
    fn motion_finishes_opaque_without_long_or_invisible_entrances() {
        for kind in [
            Entrance::Popover,
            Entrance::Dialog,
            Entrance::Section,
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
    fn travel_settles_without_overshoot_and_anchored_surfaces_stay_fixed() {
        for kind in [Entrance::Inspector, Entrance::Wizard, Entrance::Dialog] {
            let (x, y) = kind.offset(0.0);
            assert!(x + y > 0.0 && x + y <= 12.0);
            assert_eq!(kind.offset(entrance_ease(0.5)), (x / 2.0, y / 2.0));
            assert_eq!(kind.offset(1.0), (0.0, 0.0));
        }
        for kind in [
            Entrance::Section,
            Entrance::Inventory,
            Entrance::Popover,
            Entrance::Notice,
        ] {
            assert_eq!(kind.offset(0.0), (0.0, 0.0));
        }
        assert_eq!(entrance_ease(-1.0), 0.0);
        assert_eq!(entrance_ease(2.0), 1.0);
    }

    #[test]
    fn inventory_motion_remains_visible_through_early_frames() {
        let opacity = |progress| Entrance::Inventory.opacity(entrance_ease(progress));
        assert!(opacity(0.25) < 0.75);
        assert!(opacity(0.5) > opacity(0.25));
        assert_eq!(opacity(1.0), 1.0);
    }
}
