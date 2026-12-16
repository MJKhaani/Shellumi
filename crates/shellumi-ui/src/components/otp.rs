//! Compact authenticator field layout. The app supplies one masked input.
use super::form::form_field;
use crate::{
    density,
    theme::{rgb, ShellumiTheme},
};
use gpui::{div, prelude::*, px, Div, IntoElement, SharedString};

pub const GROUP_DIGITS: usize = 3;
pub const CODE_DIGITS: usize = GROUP_DIGITS * 2;

pub fn otp_field(label: impl Into<SharedString>, input: impl IntoElement) -> Div {
    otp_field_frame(label, input, true, "Type or paste the six-digit code.")
}

/// An inert placeholder, not a focusable or editable input. Keeps the same
/// compact field footprint while a provider has not issued a challenge.
pub fn disabled_otp_field(label: impl Into<SharedString>, hint: &'static str) -> Div {
    otp_field_frame(
        label,
        div()
            .min_h(px(density::field_height(34.0)))
            .flex()
            .items_center()
            .px(px(8.0))
            .rounded_md()
            .border_1()
            .border_color(rgb(ShellumiTheme::SEPARATOR))
            .bg(rgb(ShellumiTheme::SURFACE))
            .text_color(rgb(ShellumiTheme::TEXT_SECONDARY))
            .text_size(density::input_text_size())
            .child("••• •••"),
        false,
        hint,
    )
}

fn otp_field_frame(
    label: impl Into<SharedString>,
    input: impl IntoElement,
    required: bool,
    hint: &'static str,
) -> Div {
    div().flex_shrink_0().child(form_field(
        label,
        required,
        div().w(px(136.0)).max_w_full().flex_shrink_0().child(input),
        None::<SharedString>,
        Some(hint),
    ))
}
