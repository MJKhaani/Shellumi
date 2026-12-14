//! Centered, reusable empty inventory state.
use crate::theme::{rgb, text_primary, text_secondary, ShellumiTheme};
use gpui::{div, prelude::*, px, AnyElement, Div, FontWeight, SharedString};

pub fn empty_state(
    icon: impl IntoElement,
    title: impl Into<SharedString>,
    detail: impl Into<SharedString>,
) -> Div {
    empty_state_content(icon, title, detail, None).h_full()
}

pub fn empty_state_with_action(
    icon: impl IntoElement,
    title: impl Into<SharedString>,
    detail: impl Into<SharedString>,
    action: Option<AnyElement>,
) -> Div {
    empty_state_content(icon, title, detail, action).flex_1()
}

fn empty_state_content(
    icon: impl IntoElement,
    title: impl Into<SharedString>,
    detail: impl Into<SharedString>,
    action: Option<AnyElement>,
) -> Div {
    let has_action = action.is_some();
    let detail = div().w_full().min_w_0().flex().flex_col().child(
        div()
            .w_full()
            .flex_shrink_0()
            .text_xs()
            .line_height(px(16.0))
            .text_color(text_secondary())
            .child(detail.into()),
    );
    div()
        .w_full()
        .min_h(px(if has_action { 200.0 } else { 120.0 }))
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
                .flex_shrink_0()
                .text_sm()
                .font_weight(FontWeight::SEMIBOLD)
                .text_color(text_primary())
                .child(title.into()),
        )
        .child(
            div()
                .w_full()
                .flex_shrink_0()
                .flex()
                .justify_center()
                .child(
                    div()
                        .w_full()
                        .max_w(px(300.0))
                        .min_w_0()
                        // Reserve two lines before the CTA. GPUI can first measure
                        // at the wider available space and wrap again at this cap.
                        .min_h(px(if has_action { 32.0 } else { 0.0 }))
                        .child(detail),
                ),
        )
        .children(action.map(|action| div().flex_shrink_0().mt_2().child(action)))
}
