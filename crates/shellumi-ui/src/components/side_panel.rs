//! Floating right-side surface. Its bounds do not participate in content layout.
use super::button::{AppButton, ButtonVariant};
use crate::theme::{rgb, sidebar_bg, text_primary, ShellumiTheme};
use gpui::{div, prelude::*, px, Div, ElementId, Hsla, IntoElement, Stateful};

// Fade only the surface; child controls and input occlusion stay unchanged.
const OVERLAY_BACKGROUND_OPACITY: f32 = 0.60;

/// Mount after the content in a positioned container. Only the panel's own
/// bounds occlude input; visible content beside it remains interactive.
pub fn overlay(id: impl Into<ElementId>, viewport_width: f32) -> Stateful<Div> {
    div()
        .id(id)
        .absolute()
        .top_1()
        .bottom_1()
        .right_1()
        .w(px(panel_width(viewport_width)))
        .min_h_0()
        .overflow_hidden()
        .occlude()
        .flex()
        .flex_col()
        .p_2()
        .gap_2()
        .rounded_md()
        .border_1()
        .border_color(rgb(ShellumiTheme::SEPARATOR))
        .bg(Hsla::from(sidebar_bg()).opacity(OVERLAY_BACKGROUND_OPACITY))
        .text_color(text_primary())
        .shadow_lg()
}

/// Font-independent close glyph: native UI text, not the optional icon font.
pub fn close_button(id: impl Into<ElementId>, tooltip: &'static str) -> Stateful<Div> {
    AppButton::compact_toolbar(
        id,
        div()
            .text_size(px(17.0))
            .font_weight(gpui::FontWeight::MEDIUM)
            .child("×"),
        tooltip,
        ButtonVariant::Ghost,
        false,
    )
    .tab_index(0)
}

fn panel_width(viewport_width: f32) -> f32 {
    let available = (viewport_width - 8.0).max(0.0);
    (available * 0.33).clamp(228.0, 320.0).min(available)
}

/// Put tab-specific scroll state in the body, not in the header or footer.
pub fn scroll_body(id: impl Into<ElementId>, content: impl IntoElement) -> Stateful<Div> {
    div()
        .id(id)
        .flex_1()
        .min_h_0()
        .min_w_0()
        .overflow_y_scroll()
        .child(div().w_full().min_w_0().child(content))
}

#[cfg(test)]
mod tests {
    use super::panel_width;

    #[test]
    fn width_is_bounded_without_exceeding_small_viewports() {
        assert_eq!(panel_width(200.0), 192.0);
        assert_eq!(panel_width(640.0), 228.0);
        assert_eq!(panel_width(1400.0), 320.0);
    }
}
