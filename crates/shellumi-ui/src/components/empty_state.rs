//! Centered, reusable empty inventory state.
use crate::theme::{rgb, text_primary, text_secondary, ShellumiTheme};
use gpui::{div, prelude::*, px, Div, FontWeight, SharedString};

pub fn empty_state(
    icon: impl IntoElement,
    title: impl Into<SharedString>,
    detail: impl Into<SharedString>,
) -> Div {
    div()
        .w_full()
        .h_full()
        .min_h(px(120.0))
        .flex()
        .flex_col()
        .items_center()
        .justify_center()
        .gap_2()
        .px_4()
        .py_3()
        .text_center()
        .child(
            div()
                .size(px(48.0))
                .flex_shrink_0()
                .flex()
                .items_center()
                .justify_center()
                .rounded_lg()
                .bg(rgb(ShellumiTheme::SURFACE_ACTIVE))
                .child(icon),
        )
        .child(
            div()
                .w_full()
                .text_sm()
                .font_weight(FontWeight::SEMIBOLD)
                .text_color(text_primary())
                .child(title.into()),
        )
        .child(
            div()
                .w_full()
                .max_w(px(300.0))
                .text_xs()
                .text_color(text_secondary())
                .child(detail.into()),
        )
}
