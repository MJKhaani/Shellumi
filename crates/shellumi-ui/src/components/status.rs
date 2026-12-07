#![allow(dead_code)]
//! Status indicators, empty states, and error presentations.

use crate::components::button::AppTooltip;
use crate::theme::{
    danger, rgb, success, surface, text_primary, text_secondary, text_tertiary, warning,
    ShellumiTheme,
};
use gpui::{div, prelude::*, px, AnyElement, Div, ElementId, SharedString, Stateful};

/// Categorized status state.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StatusKind {
    Online,
    Connecting,
    Reconnecting,
    Offline,
    Warning,
    Error,
}

/// A compact status dot with optional label.
pub fn status_indicator(kind: StatusKind, label: Option<impl Into<SharedString>>) -> Div {
    let dot_color = match kind {
        StatusKind::Online => success(),
        StatusKind::Connecting | StatusKind::Reconnecting => warning(),
        StatusKind::Offline => rgb(ShellumiTheme::TEXT_TERTIARY),
        StatusKind::Warning => warning(),
        StatusKind::Error => danger(),
    };

    let mut row = div().flex().items_center().gap_1p5();

    row = row.child(div().w(px(8.0)).h(px(8.0)).rounded_full().bg(dot_color));

    if let Some(l) = label {
        row = row.child(div().text_xs().text_color(text_secondary()).child(l.into()));
    }

    row
}

/// Show that a group has child groups without showing a count or making it a control.
pub fn nested_groups_indicator(id: impl Into<ElementId>) -> Stateful<Div> {
    let folder = |x, y| {
        let color = text_tertiary();
        div()
            .absolute()
            .left(px(x))
            .top(px(y))
            .w(px(10.0))
            .h(px(10.0))
            .child(
                div()
                    .absolute()
                    .left_0()
                    .top_0()
                    .w(px(5.0))
                    .h(px(4.0))
                    .rounded(px(1.0))
                    .bg(color),
            )
            .child(
                div()
                    .absolute()
                    .left_0()
                    .top(px(2.0))
                    .w_full()
                    .h(px(8.0))
                    .rounded(px(1.0))
                    .border_1()
                    .border_color(color)
                    .bg(surface()),
            )
    };

    div()
        .id(id)
        .relative()
        .size(px(16.0))
        .flex_shrink_0()
        .tooltip(|_, cx| cx.new(|_| AppTooltip("Contains subgroups".into())).into())
        .child(folder(5.0, 1.0))
        .child(folder(1.0, 4.0))
}

/// A friendly empty state message when a list, section, or search has no items.
pub fn empty_state(
    icon: Option<impl Into<AnyElement>>,
    title: impl Into<SharedString>,
    description: impl Into<SharedString>,
    action: Option<impl IntoElement>,
) -> Div {
    let mut container = div()
        .flex()
        .flex_col()
        .items_center()
        .justify_center()
        .py_12()
        .px_4()
        .gap_2()
        .text_center();

    if let Some(i) = icon {
        container = container.child(
            div()
                .text_color(rgb(ShellumiTheme::TEXT_TERTIARY))
                .mb_2()
                .child(i.into()),
        );
    }

    container = container.child(
        div()
            .text_sm()
            .font_weight(gpui::FontWeight::SEMIBOLD)
            .text_color(text_primary())
            .child(title.into()),
    );

    container = container.child(
        div()
            .text_xs()
            .text_color(text_secondary())
            .max_w(px(280.0))
            .child(description.into()),
    );

    if let Some(act) = action {
        container = container.child(div().mt_3().child(act));
    }

    container
}

/// A structured error state presentation with retry action.
pub fn error_state(
    error_message: impl Into<SharedString>,
    retry_action: Option<impl IntoElement>,
) -> Div {
    let mut container =
        div()
            .w_full()
            .flex()
            .flex_col()
            .gap_3()
            .child(crate::components::notice::notice_card(
                crate::components::notice::NoticeKind::Error,
                None,
                error_message,
            ));
    if let Some(retry) = retry_action {
        container = container.child(retry);
    }
    container
}
