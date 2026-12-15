//! Compact two-part authenticator code layout. The app supplies masked inputs.
use super::form::form_field;
use crate::theme::text_secondary;
use gpui::{div, prelude::*, px, Div, IntoElement, SharedString};

pub const PART_DIGITS: usize = 3;

pub fn otp_field(
    label: impl Into<SharedString>,
    first: impl IntoElement,
    last: impl IntoElement,
) -> Div {
    div().flex_shrink_0().child(form_field(
        label,
        true,
        div()
            .flex()
            .items_center()
            .gap_2()
            .child(div().w(px(64.0)).flex_shrink_0().child(first))
            .child(div().text_color(text_secondary()).child("–"))
            .child(div().w(px(64.0)).flex_shrink_0().child(last)),
        None::<SharedString>,
        Some("Enter two groups of three digits, or paste the full code."),
    ))
}
