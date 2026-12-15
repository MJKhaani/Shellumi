//! Compact authenticator field layout. The app supplies one masked input.
use super::form::form_field;
use gpui::{div, prelude::*, px, Div, IntoElement, SharedString};

pub const GROUP_DIGITS: usize = 3;
pub const CODE_DIGITS: usize = GROUP_DIGITS * 2;

pub fn otp_field(label: impl Into<SharedString>, input: impl IntoElement) -> Div {
    div().flex_shrink_0().child(form_field(
        label,
        true,
        div().w(px(136.0)).flex_shrink_0().child(input),
        None::<SharedString>,
        Some("Type or paste the six-digit code."),
    ))
}
