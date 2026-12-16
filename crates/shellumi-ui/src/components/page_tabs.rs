//! A page-level navigation strip embedded in an inventory header.

use crate::theme::{rgb, ShellumiTheme};
use gpui::{div, prelude::*, Div, ElementId, FocusHandle, FontWeight, Stateful};

pub fn page_tab_strip(id: impl Into<ElementId>) -> Stateful<Div> {
    div()
        .id(id)
        .flex()
        .flex_shrink_0()
        .flex_wrap()
        .items_end()
        .gap_x_3()
        .max_w_full()
        .min_w_0()
}

pub fn page_tab(
    id: impl Into<ElementId>,
    label: impl IntoElement,
    selected: bool,
    focus: &FocusHandle,
) -> Stateful<Div> {
    div()
        .id(id)
        .track_focus(focus)
        .flex()
        .flex_shrink_0()
        .items_center()
        .h(gpui::px(ShellumiTheme::CONTROL_HEIGHT))
        .px_2()
        .border_b_2()
        .border_color(if selected {
            rgb(ShellumiTheme::ACCENT_BLUE)
        } else {
            gpui::rgba(0x00000000)
        })
        .text_sm()
        .font_weight(if selected {
            FontWeight::SEMIBOLD
        } else {
            FontWeight::MEDIUM
        })
        .text_color(rgb(if selected {
            ShellumiTheme::TEXT_PRIMARY
        } else {
            ShellumiTheme::TEXT_SECONDARY
        }))
        .hover(|tab| tab.text_color(rgb(ShellumiTheme::TEXT_PRIMARY)))
        .focus(|tab| tab.bg(rgb(ShellumiTheme::SURFACE_HOVER)))
        .cursor_pointer()
        .child(label)
}
