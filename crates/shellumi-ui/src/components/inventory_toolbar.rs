//! Shared two-sided toolbar for desktop inventory views.

use crate::theme::{rgb, ShellumiTheme};
use gpui::{div, prelude::*, px, Div, ElementId, Stateful};

/// The shared inventory header height, inset and bottom rule.
pub fn inventory_header(id: impl Into<ElementId>) -> Stateful<Div> {
    div()
        .id(id)
        .flex()
        .flex_shrink_0()
        .flex_wrap()
        .items_center()
        .gap_2()
        .px_6()
        .py_3()
        .border_b_1()
        .border_color(rgb(ShellumiTheme::BORDER))
}

/// Creation and library actions stay left; compact view controls stay right.
/// Keep the groups aligned to their respective edges even if they wrap.
pub fn inventory_toolbar(
    id: impl Into<ElementId>,
    actions: impl IntoElement,
    controls: impl IntoElement,
) -> Stateful<Div> {
    inventory_header(id)
        .child(action_group().child(actions))
        .child(action_group().ml_auto().justify_end().child(controls))
}

/// Preserve the common spacing when actions need to wrap within a group.
pub fn action_group() -> Div {
    div().flex().flex_wrap().items_center().gap_2()
}

/// Keep a search field immediately to the left of its view control, even when
/// the surrounding toolbar wraps actions onto another row.
pub fn filter_and_view(filter: impl IntoElement, view: impl IntoElement) -> Div {
    div()
        .flex()
        .items_center()
        .gap_2()
        .min_w_0()
        .max_w_full()
        .child(div().w(px(200.0)).min_w_0().child(filter))
        .child(view)
}
