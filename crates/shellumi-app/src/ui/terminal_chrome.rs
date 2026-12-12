//! Shared layout for terminal panes and the graphical transfer view.

use crate::theme::{rgb, MacTheme};
use gpui::{div, prelude::*, Div, SharedString};

pub(crate) const TERMINAL_INSET: f32 = 4.0;
pub(crate) const TERMINAL_SPLIT_GAP: f32 = 4.0;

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
        .rounded_md()
        .bg(rgb(MacTheme::SURFACE))
        .border_1()
        .border_color(rgb(if active {
            MacTheme::ACCENT_BLUE
        } else {
            MacTheme::BORDER
        }))
}

pub(crate) fn terminal_pane_toolbar(resources: Option<Div>) -> Div {
    div()
        .flex_shrink_0()
        .flex()
        .items_center()
        .justify_between()
        .gap_1()
        .px_1()
        .py_0p5()
        .bg(rgb(MacTheme::SURFACE))
        .rounded_sm()
        .children(resources.map(|graphs| div().flex_1().min_w_0().child(graphs)))
}
