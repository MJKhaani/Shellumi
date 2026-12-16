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

const DISCOVERY_SOURCE_WIDTH: f32 = 310.0;

/// One visual hierarchy for Self-Hosted and Cloud discovery.
pub fn discovery_heading(
    title: impl Into<SharedString>,
    description: impl Into<SharedString>,
) -> Div {
    div()
        .w_full()
        .min_w_0()
        .flex()
        .flex_col()
        .flex_shrink_0()
        .gap_1()
        .child(
            div()
                .text_size(px(27.0))
                .font_weight(FontWeight::SEMIBOLD)
                .child(title.into()),
        )
        .child(discovery_description(description))
}

pub fn discovery_description(text: impl Into<SharedString>) -> Div {
    div()
        .text_size(px(14.0))
        .text_color(rgb(ShellumiTheme::TEXT_SECONDARY))
        .child(text.into())
}

/// Keep the change action beside its source name in both flows.
pub fn discovery_source_path(
    section: &'static str,
    provider: &'static str,
    action: Option<gpui::AnyElement>,
) -> Div {
    div()
        .flex()
        .flex_wrap()
        .items_center()
        .flex_shrink_0()
        .gap_3()
        .child(
            div()
                .text_sm()
                .text_color(rgb(ShellumiTheme::TEXT_SECONDARY))
                .child(section),
        )
        .child(
            div()
                .text_sm()
                .text_color(rgb(ShellumiTheme::TEXT_SECONDARY))
                .child("›"),
        )
        .child(
            div()
                .text_sm()
                .font_weight(FontWeight::SEMIBOLD)
                .child(provider),
        )
        .children(action)
}

pub fn discovery_source_grid() -> Div {
    div()
        .flex()
        .flex_wrap()
        .w_full()
        .max_w(px(3.0 * DISCOVERY_SOURCE_WIDTH + 24.0))
        .gap_3()
}

pub fn discovery_connect_card() -> Div {
    div()
        .min_w_0()
        .flex()
        .flex_col()
        .gap_4()
        .p_5()
        .rounded_lg()
        .border_1()
        .border_color(rgb(ShellumiTheme::SEPARATOR))
        .bg(rgb(ShellumiTheme::SURFACE))
}

pub fn discovery_card_heading(
    icon: impl IntoElement,
    title: impl Into<SharedString>,
) -> Stateful<Div> {
    let title = title.into();
    div()
        .id(title.clone())
        .w_full()
        .min_w_0()
        .flex()
        .flex_shrink_0()
        .items_center()
        .gap_3()
        .child(div().flex_shrink_0().child(icon))
        .child(
            // In scrolling GPUI columns a bare flex child can measure at
            // min-content width. Fill the space beside the icon explicitly.
            div()
                .flex_1()
                .min_w(px(125.0))
                .line_clamp(2)
                .text_ellipsis()
                .overflow_hidden()
                .text_size(px(17.0))
                .font_weight(FontWeight::SEMIBOLD)
                .child(title),
        )
}

/// Use the full-size artwork, not a toolbar-sized glyph, on help cards.
pub const DISCOVERY_GUIDANCE_ICON_SIZE: f32 = 48.0;

/// At narrow widths the aside moves below the form. Verification cards
/// stretch together on the same row; guidance cards retain their own height.
pub fn discovery_connect_columns(
    form: impl gpui::Styled + IntoElement,
    aside: impl gpui::Styled + IntoElement,
    match_heights: bool,
) -> Div {
    let (main_width, aside_width) = if match_heights {
        (0.57, 0.39)
    } else {
        (0.65, 0.31)
    };
    let mut row = div()
        .w_full()
        .min_w_0()
        .max_w(px(1160.0))
        .flex()
        .flex_wrap()
        .gap_4();
    row.style().align_items = Some(if match_heights {
        gpui::AlignItems::Stretch
    } else {
        gpui::AlignItems::Start
    });
    row.child(
        form.w(gpui::relative(main_width))
            .min_w(px(345.0))
            .max_w_full()
            .flex_grow(),
    )
    .child(
        aside
            .w(gpui::relative(aside_width))
            .min_w(px(265.0))
            .max_w_full()
            .flex_grow(),
    )
}

/// A focusable source choice, not a tab: selecting it opens a setup flow.
pub fn inventory_source_card(
    id: impl Into<ElementId>,
    focus: &FocusHandle,
    icon: impl IntoElement,
    title: impl Into<SharedString>,
    detail: impl Into<SharedString>,
    kind: impl Into<SharedString>,
    connect_bounds: Option<&gpui::ScrollHandle>,
) -> Stateful<Div> {
    let connect = div()
        .id("inventory-source-connect")
        .mt_auto()
        .pt_2()
        .flex()
        .flex_shrink_0()
        .justify_between()
        .items_center()
        .text_xs()
        .font_weight(FontWeight::SEMIBOLD)
        .border_t_1()
        .border_color(rgb(ShellumiTheme::SEPARATOR))
        .text_color(crate::theme::accent_blue())
        .child("Connect")
        .child("›")
        .when_some(connect_bounds, |element, bounds| {
            element.track_scroll(bounds)
        });
    div()
        .id(id)
        .track_focus(focus)
        .w(px(DISCOVERY_SOURCE_WIDTH))
        .max_w_full()
        .min_h(px(192.0))
        .flex_shrink_0()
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
        .child(div().flex().items_center().child(icon))
        .child(
            div()
                .text_size(px(17.0))
                .font_weight(FontWeight::SEMIBOLD)
                .child(title.into()),
        )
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
        .child(connect)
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
