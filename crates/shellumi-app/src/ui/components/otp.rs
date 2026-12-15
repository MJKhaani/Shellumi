//! Shared masked authenticator input for desktop flows.
use crate::text_input::TextInput;
use gpui::{App, AppContext, Context, Div, Entity};
use shellumi_core::SecretString;
use shellumi_ui::components::otp::{otp_field, PART_DIGITS};

pub(crate) struct Otp {
    first: Entity<TextInput>,
    last: Entity<TextInput>,
}

impl Otp {
    pub(crate) fn new<T: 'static>(cx: &mut Context<T>) -> Self {
        let first = cx.new(|cx| TextInput::new(cx, "", "•••").otp_part());
        let last = cx.new(|cx| TextInput::new(cx, "", "•••").otp_part());
        first.update(cx, |input, _| input.link_otp_part(last.downgrade(), true));
        last.update(cx, |input, _| input.link_otp_part(first.downgrade(), false));
        Self { first, last }
    }

    pub(crate) fn field(&self, label: &'static str) -> Div {
        otp_field(label, self.first.clone(), self.last.clone())
    }

    pub(crate) fn code(&self, cx: &App) -> Option<SecretString> {
        let first = self.first.read(cx).value();
        let last = self.last.read(cx).value();
        if [first, last]
            .into_iter()
            .all(|part| part.len() == PART_DIGITS && part.bytes().all(|byte| byte.is_ascii_digit()))
        {
            Some(SecretString::new([first, last].concat()))
        } else {
            None
        }
    }

    pub(crate) fn clear(&self, cx: &mut App) {
        self.first.update(cx, |input, cx| input.clear_secret(cx));
        self.last.update(cx, |input, cx| input.clear_secret(cx));
    }
}
