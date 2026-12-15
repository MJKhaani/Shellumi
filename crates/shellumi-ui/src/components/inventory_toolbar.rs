//! Shared two-sided toolbar for desktop inventory views.

use crate::theme::{rgb, ShellumiTheme};
use gpui::{div, prelude::*, px, Div, ElementId, FocusHandle, FontWeight, SharedString, Stateful};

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

/// A focusable source choice, not a tab: selecting it opens a setup flow.
pub fn inventory_source_card(
    id: impl Into<ElementId>,
    focus: &FocusHandle,
    icon: impl IntoElement,
    title: impl Into<SharedString>,
    detail: impl Into<SharedString>,
    kind: impl Into<SharedString>,
) -> Stateful<Div> {
    div()
        .id(id)
        .track_focus(focus)
        .w(px(310.0))
        .max_w_full()
        .min_h(px(130.0))
        .p_4()
        .rounded_lg()
        .border_1()
        .border_color(rgb(ShellumiTheme::SEPARATOR))
        .bg(rgb(ShellumiTheme::SURFACE))
        .cursor_pointer()
        .hover(|card| {
            card.bg(rgb(ShellumiTheme::SURFACE_HOVER))
                .border_color(crate::theme::accent_blue())
        })
        .focus(|card| card.border_color(crate::theme::accent_blue()))
        .flex()
        .flex_col()
        .gap_2()
        .child(
            div()
                .flex()
                .items_center()
                .justify_between()
                .child(icon)
                .child(div().text_color(crate::theme::accent_blue()).child("→")),
        )
        .child(div().font_weight(FontWeight::SEMIBOLD).child(title.into()))
        .child(
            div()
                .text_sm()
                .text_color(rgb(ShellumiTheme::TEXT_SECONDARY))
                .child(detail.into()),
        )
        .child(
            div()
                .text_xs()
                .text_color(rgb(ShellumiTheme::TEXT_SECONDARY))
                .child(kind.into()),
        )
}

/// Show the current stage of an inventory workflow without adding tabs.
pub fn inventory_progress_steps(labels: &[&str], active: usize) -> Div {
    div()
        .flex()
        .flex_wrap()
        .gap_2()
        .flex_shrink_0()
        .children(labels.iter().enumerate().map(|(index, label)| {
            div()
                .px_3()
                .py_1()
                .rounded_md()
                .text_sm()
                .when(index == active, |step| {
                    step.bg(rgb(ShellumiTheme::SURFACE_ACTIVE))
                        .font_weight(FontWeight::SEMIBOLD)
                })
                .when(index != active, |step| {
                    step.text_color(rgb(ShellumiTheme::TEXT_SECONDARY))
                })
                .child(if index < active {
                    format!("✓  {label}")
                } else {
                    format!("{}  {label}", index + 1)
                })
        }))
}
