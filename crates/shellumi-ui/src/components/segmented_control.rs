//! A compact single-choice control for a small number of related options.

use crate::theme::{accent_blue, rgb, ShellumiTheme};
use gpui::{div, prelude::*, px, Div, ElementId, FocusHandle, FontWeight, SharedString, Stateful};

/// Compact is intended for dense surfaces such as inspectors.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SegmentSize {
    Standard,
    Compact,
}

impl SegmentSize {
    fn metrics(self) -> (f32, f32, f32) {
        match self {
            Self::Standard => (32.0, 13.0, 12.0),
            Self::Compact => (24.0, 11.0, 6.0),
        }
    }
}

pub fn segmented_group(id: impl Into<ElementId>, size: SegmentSize) -> Stateful<Div> {
    let radius = match size {
        SegmentSize::Standard => ShellumiTheme::CONTROL_RADIUS,
        SegmentSize::Compact => 5.0,
    };
    div()
        .id(id)
        .w_full()
        .min_w_0()
        .flex()
        .flex_shrink_0()
        .overflow_hidden()
        .rounded(px(radius))
        .border_1()
        .border_color(rgb(ShellumiTheme::BORDER))
        .bg(rgb(ShellumiTheme::INPUT_BG))
}

/// Selection is owned by the caller; render exactly one segment selected.
pub fn segment(
    id: impl Into<ElementId>,
    label: impl Into<SharedString>,
    size: SegmentSize,
    selected: bool,
    first: bool,
    enabled: bool,
    focus: &FocusHandle,
) -> Stateful<Div> {
    let (height, text, padding) = size.metrics();
    div()
        .id(id)
        .flex_1()
        .flex()
        .min_w_0()
        .h(px(height))
        .px(px(padding))
        .items_center()
        .justify_center()
        .when(!first, |s| {
            s.border_l_1().border_color(rgb(ShellumiTheme::BORDER))
        })
        .when(selected, |s| s.bg(rgb(ShellumiTheme::SURFACE_ACTIVE)))
        .text_size(px(text))
        .font_weight(if selected {
            FontWeight::SEMIBOLD
        } else {
            FontWeight::MEDIUM
        })
        .text_color(rgb(if selected || enabled {
            ShellumiTheme::TEXT_PRIMARY
        } else {
            ShellumiTheme::TEXT_TERTIARY
        }))
        .when(enabled, |s| {
            s.track_focus(focus)
                .cursor_pointer()
                .focus(|s| s.border_b_2().border_color(accent_blue()))
                .hover(move |s| {
                    if selected {
                        s
                    } else {
                        s.bg(rgb(ShellumiTheme::SURFACE_HOVER))
                    }
                })
        })
        .child(div().min_w_0().truncate().child(label.into()))
}

/// Keyboard traversal for a group. Home/End select the first/last option.
pub fn segment_navigation(current: usize, count: usize, key: &str) -> Option<usize> {
    if current >= count {
        return None;
    }
    match key {
        "left" => Some(if current == 0 { count - 1 } else { current - 1 }),
        "right" => Some(if current + 1 == count { 0 } else { current + 1 }),
        "home" => Some(0),
        "end" => Some(count - 1),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn compact_segments_shrink_height_font_and_padding() {
        let (h, text, pad) = SegmentSize::Compact.metrics();
        let (normal_h, normal_text, normal_pad) = SegmentSize::Standard.metrics();
        assert!(h < normal_h && text < normal_text && pad < normal_pad);
    }

    #[test]
    fn segment_keyboard_navigation_wraps_and_ignores_invalid_state() {
        assert_eq!(segment_navigation(0, 4, "left"), Some(3));
        assert_eq!(segment_navigation(3, 4, "right"), Some(0));
        assert_eq!(segment_navigation(2, 4, "home"), Some(0));
        assert_eq!(segment_navigation(2, 4, "end"), Some(3));
        assert_eq!(segment_navigation(2, 4, "space"), None);
        assert_eq!(segment_navigation(0, 0, "left"), None);
        assert_eq!(segment_navigation(4, 4, "home"), None);
    }
}
