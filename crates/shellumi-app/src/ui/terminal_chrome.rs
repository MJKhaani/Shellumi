//! Shared workspace heading and pane frame for terminal-like sessions.

use crate::theme::{rgb, MacTheme};
use gpui::{div, prelude::*, Div, SharedString};

pub(crate) fn terminal_header(
    title: impl Into<SharedString>,
    subtitle: impl Into<SharedString>,
) -> Div {
    div()
        .flex_shrink_0()
        .flex()
        .items_center()
        .justify_between()
        .flex_wrap()
        .gap_2()
        .child(
            div()
                .flex_1()
                .min_w_0()
                .flex()
                .flex_col()
                .gap_1()
                .child(div().text_2xl().truncate().child(title.into()))
                .child(
                    div()
                        .text_color(rgb(MacTheme::TEXT_SECONDARY))
                        .child(subtitle.into()),
                ),
        )
}

pub(crate) fn terminal_pane_frame(active: bool) -> Div {
    div()
        .min_h_0()
        .min_w_0()
        .overflow_hidden()
        .flex_1()
        .flex()
        .flex_col()
        .gap_2()
        .p_2()
        .rounded_md()
        .bg(rgb(MacTheme::SURFACE))
        .border_1()
        .border_color(rgb(if active {
            MacTheme::ACCENT_BLUE
        } else {
            MacTheme::BORDER
        }))
}

pub(crate) fn terminal_pane_toolbar() -> Div {
    div()
        .flex_shrink_0()
        .flex()
        .items_center()
        .justify_between()
        .px_2()
        .py_1()
        .bg(rgb(MacTheme::SURFACE))
        .rounded_sm()
}
