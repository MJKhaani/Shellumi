//! Shared masked authenticator input for desktop flows.
use crate::text_input::TextInput;
use gpui::{App, AppContext, Context, Div, Entity};
use shellumi_core::SecretString;
use shellumi_ui::components::otp::{otp_field, CODE_DIGITS};

pub(crate) struct Otp {
    input: Entity<TextInput>,
}

impl Otp {
    pub(crate) fn new<T: 'static>(cx: &mut Context<T>) -> Self {
        Self {
            input: cx.new(|cx| TextInput::new(cx, "", "••• •••").otp()),
        }
    }

    pub(crate) fn field(&self, label: &'static str) -> Div {
        otp_field(label, self.input.clone())
    }

    #[cfg(feature = "monitoring-acceptance")]
    pub(crate) fn input_bounds(&self, cx: &App) -> gpui::Bounds<gpui::Pixels> {
        self.input.read(cx).painted_bounds()
    }

    pub(crate) fn code(&self, cx: &App) -> Option<SecretString> {
        let digits = self.input.read(cx).value();
        if digits.len() == CODE_DIGITS && digits.bytes().all(|byte| byte.is_ascii_digit()) {
            Some(SecretString::new(digits.to_owned()))
        } else {
            None
        }
    }

    pub(crate) fn clear(&self, cx: &mut App) {
        self.input.update(cx, |input, cx| input.clear_secret(cx));
    }
}
