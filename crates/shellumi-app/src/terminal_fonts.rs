//! Register optional, build-time embedded fonts before any terminal is rendered.
use shellumi_storage::desktop::TerminalFont;
use std::borrow::Cow;
use std::sync::OnceLock;

include!(concat!(env!("OUT_DIR"), "/terminal_fonts.rs"));

static AVAILABLE: OnceLock<Vec<String>> = OnceLock::new();

pub(crate) fn register(cx: &gpui::App) {
    let text_system = cx.text_system();
    if !FONTS.is_empty() {
        let fonts = FONTS.iter().map(|bytes| Cow::Borrowed(*bytes)).collect();
        if let Err(error) = text_system.add_fonts(fonts) {
            tracing::warn!(error = %error, "Could not register bundled terminal fonts");
        }
    }
    let names = text_system.all_font_names();
    if !names
        .iter()
        .any(|name| name == TerminalFont::default().label())
    {
        tracing::warn!("Default Nerd Font unavailable; using platform monospace fallback");
    }
    let _ = AVAILABLE.set(names);
}

pub(crate) fn available(font: TerminalFont) -> bool {
    font == TerminalFont::System
        || AVAILABLE
            .get()
            .is_some_and(|names| names.iter().any(|name| name == font.label()))
}

pub(crate) fn effective(font: TerminalFont) -> &'static str {
    if font != TerminalFont::System && available(font) {
        font.label()
    } else {
        crate::MONOSPACE_FONT
    }
}

#[cfg(feature = "monitoring-acceptance")]
pub(crate) fn verify_bundled_prompt_glyphs(cx: &gpui::App) {
    if FONTS.is_empty() {
        return;
    }
    register(cx);
    let font = effective(TerminalFont::JetBrainsMono);
    assert_eq!(font, TerminalFont::JetBrainsMono.label());
    let text = cx.text_system();
    let font_id = text.resolve_font(&gpui::font(font));
    for glyph in ['\u{e0b0}', '\u{f07b}'] {
        assert!(
            text.advance(font_id, gpui::px(14.0), glyph).is_ok(),
            "the bundled JetBrains Mono font must resolve a Powerline separator and a folder glyph"
        );
    }
}
