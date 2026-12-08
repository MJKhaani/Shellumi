//! Shared two-sided toolbar for desktop inventory views.

use crate::theme::{rgb, ShellumiTheme};
use gpui::{div, prelude::*, Div, ElementId, Stateful};

/// Creation and library actions stay left; compact view controls stay right.
/// Keep the groups aligned to their respective edges even if they wrap.
pub fn inventory_toolbar(
    id: impl Into<ElementId>,
    actions: impl IntoElement,
    controls: impl IntoElement,
) -> Stateful<Div> {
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
        .child(action_group().child(actions))
        .child(action_group().ml_auto().justify_end().child(controls))
}

/// Preserve the common spacing when actions need to wrap within a group.
pub fn action_group() -> Div {
    div().flex().flex_wrap().items_center().gap_2()
}
