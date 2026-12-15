#![allow(dead_code)]

use gpui::{div, px, Div, FontWeight, IntoElement, ParentElement, Rgba, SharedString, Styled};
use std::cell::Cell;
use std::sync::atomic::{AtomicBool, AtomicU8, Ordering};

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
#[repr(u8)]
pub enum AppScheme {
    System,
    #[default]
    Dark,
    Light,
    Midnight,
}

static APP_SCHEME: AtomicU8 = AtomicU8::new(AppScheme::Dark as u8);
static SYSTEM_LIGHT: AtomicBool = AtomicBool::new(false);

thread_local! {
    static WINDOW_PREVIEW: Cell<Option<WindowThemePreview>> = const { Cell::new(None) };
}

/// An isolated theme used until the appearance choice is committed.
#[derive(Clone, Copy)]
pub struct WindowThemePreview {
    scheme: AppScheme,
    system_light: bool,
}

impl WindowThemePreview {
    pub fn new(scheme: AppScheme, system_light: bool) -> Self {
        Self {
            scheme,
            system_light,
        }
    }

    pub fn scope<R>(self, render: impl FnOnce() -> R) -> R {
        struct Restore(Option<WindowThemePreview>);
        impl Drop for Restore {
            fn drop(&mut self) {
                WINDOW_PREVIEW.set(self.0);
            }
        }
        let _restore = Restore(WINDOW_PREVIEW.replace(Some(self)));
        render()
    }

    /// GPUI renders child views lazily, after the root Render call ends.
    /// Carry the preview through those passes as well.
    pub fn wrap(self, child: impl IntoElement) -> impl IntoElement {
        PreviewElement {
            preview: self,
            child: child.into_any_element(),
        }
    }
}

struct PreviewElement {
    preview: WindowThemePreview,
    child: gpui::AnyElement,
}

impl IntoElement for PreviewElement {
    type Element = Self;

    fn into_element(self) -> Self {
        self
    }
}

impl gpui::Element for PreviewElement {
    type RequestLayoutState = ();
    type PrepaintState = ();

    fn id(&self) -> Option<gpui::ElementId> {
        None
    }

    fn source_location(&self) -> Option<&'static std::panic::Location<'static>> {
        None
    }

    fn request_layout(
        &mut self,
        _: Option<&gpui::GlobalElementId>,
        _: Option<&gpui::InspectorElementId>,
        window: &mut gpui::Window,
        cx: &mut gpui::App,
    ) -> (gpui::LayoutId, ()) {
        (
            self.preview.scope(|| self.child.request_layout(window, cx)),
            (),
        )
    }

    fn prepaint(
        &mut self,
        _: Option<&gpui::GlobalElementId>,
        _: Option<&gpui::InspectorElementId>,
        _: gpui::Bounds<gpui::Pixels>,
        _: &mut (),
        window: &mut gpui::Window,
        cx: &mut gpui::App,
    ) {
        self.preview.scope(|| self.child.prepaint(window, cx));
    }

    fn paint(
        &mut self,
        _: Option<&gpui::GlobalElementId>,
        _: Option<&gpui::InspectorElementId>,
        _: gpui::Bounds<gpui::Pixels>,
        _: &mut (),
        _: &mut (),
        window: &mut gpui::Window,
        cx: &mut gpui::App,
    ) {
        self.preview.scope(|| self.child.paint(window, cx));
    }
}

impl AppScheme {
    pub const ALL: [Self; 4] = [Self::System, Self::Dark, Self::Light, Self::Midnight];

    pub fn current() -> Self {
        if let Some(preview) = WINDOW_PREVIEW.get() {
            return preview.scheme;
        }
        match APP_SCHEME.load(Ordering::Relaxed) {
            0 => Self::System,
            2 => Self::Light,
            3 => Self::Midnight,
            _ => Self::Dark,
        }
    }

    pub fn set(self) {
        APP_SCHEME.store(self as u8, Ordering::Relaxed);
    }

    pub fn set_system_light(light: bool) {
        SYSTEM_LIGHT.store(light, Ordering::Relaxed);
    }

    pub(crate) fn effective(self) -> Self {
        match self {
            Self::System
                if WINDOW_PREVIEW
                    .get()
                    .map_or_else(|| SYSTEM_LIGHT.load(Ordering::Relaxed), |p| p.system_light) =>
            {
                Self::Light
            }
            Self::System => Self::Dark,
            other => other,
        }
    }

    pub fn id(self) -> &'static str {
        match self {
            Self::System => "system",
            Self::Dark => "dark",
            Self::Light => "light",
            Self::Midnight => "midnight",
        }
    }

    pub fn from_id(id: &str) -> Option<Self> {
        Self::ALL.into_iter().find(|scheme| scheme.id() == id)
    }

    /// Resolve one semantic preview color without changing any window's active theme.
    pub fn preview_color(self, token: u32) -> Rgba {
        gpui::rgb(resolve_app_color(self.effective(), token))
    }

    pub fn label(self) -> &'static str {
        match self {
            Self::System => "Follow system",
            Self::Dark => "Graphite Dark",
            Self::Light => "Light",
            Self::Midnight => "Midnight Blue",
        }
    }
}

/// Resolve legacy graphite semantic colors at the presentation boundary.
/// Use gpui::rgb directly for literal protocol colors and terminal ANSI palettes.
pub fn rgb(color: u32) -> Rgba {
    gpui::rgb(resolve_app_color(AppScheme::current().effective(), color))
}

fn resolve_app_color(scheme: AppScheme, color: u32) -> u32 {
    let (light, midnight) = match color {
        ShellumiTheme::WINDOW_BG => (0xf7f8fa, 0x101623),
        ShellumiTheme::CONTENT_BG => (0xf3f5f8, 0x0c1220),
        ShellumiTheme::SIDEBAR_BG => (0xe8edf3, 0x151e30),
        ShellumiTheme::SURFACE => (0xffffff, 0x1b263b),
        ShellumiTheme::SURFACE_HOVER => (0xe4eaf1, 0x28364c),
        ShellumiTheme::SURFACE_ACTIVE => (0xd6e5f6, 0x324760),
        ShellumiTheme::INPUT_BG => (0xf8fafc, 0x202d43),
        ShellumiTheme::SEPARATOR_SUBTLE => (0xdbe2eb, 0x293a51),
        ShellumiTheme::BADGE_NAVY => (0x174a76, 0x205780),
        ShellumiTheme::BADGE_DEEP_BLUE => (0x15385b, 0x1c416a),
        ShellumiTheme::CODE_BG => (0xe9eef4, 0x101928),
        ShellumiTheme::TEXT_PRIMARY => (0x182333, 0xe7edf8),
        ShellumiTheme::TEXT_SECONDARY => (0x48596c, 0xa9b7ce),
        ShellumiTheme::TEXT_TERTIARY => (0x617387, 0x8798b3),
        ShellumiTheme::ACCENT_BLUE => (0x0969d3, 0x438df0),
        ShellumiTheme::ACCENT_BLUE_HOVER => (0x0759b5, 0x68a6fc),
        ShellumiTheme::ACCENT_BLUE_MUTED => (0x28649a, 0x296ac0),
        ShellumiTheme::SUCCESS => (0x137b39, 0x52d684),
        ShellumiTheme::WARNING => (0x946200, 0xffd166),
        ShellumiTheme::DANGER => (0xc12828, 0xff6666),
        _ => return color,
    };
    match scheme {
        AppScheme::Light => light,
        AppScheme::Midnight => midnight,
        _ => color,
    }
}

/// Shared cross-platform graphite and blue visual design tokens.
pub struct ShellumiTheme;

impl ShellumiTheme {
    // Window & layout canvases (gpui_macos_dark_gallery neutral graphite palette)
    pub const WINDOW_BG: u32 = 0x1c1c1e;
    pub const CONTENT_BG: u32 = 0x18181a;
    pub const SIDEBAR_BG: u32 = 0x252528;
    pub const TOOLBAR_BG: u32 = 0x2c2c2e;

    // Surfaces, cards, and containers
    pub const SURFACE: u32 = 0x2c2c2e;
    pub const SURFACE_HOVER: u32 = 0x38383a;
    pub const SURFACE_ACTIVE: u32 = 0x46464a;
    pub const INPUT_BG: u32 = 0x303034;
    pub const SEPARATOR: u32 = 0x46464a;
    pub const SEPARATOR_SUBTLE: u32 = 0x3a3a3f;
    pub const BORDER: u32 = 0x46464a;

    // Badge and specialized code backgrounds from gallery
    pub const BADGE_NAVY: u32 = 0x174a76;
    pub const BADGE_DEEP_BLUE: u32 = 0x15385b;
    pub const CODE_BG: u32 = 0x101317;

    // Typography hierarchy
    pub const TEXT_PRIMARY: u32 = 0xf5f5f7;
    pub const TEXT_SECONDARY: u32 = 0xa1a1a6;
    pub const TEXT_TERTIARY: u32 = 0x767680;

    // Semantic roles & system accents
    pub const ACCENT_BLUE: u32 = 0x0a84ff;
    pub const ACCENT_BLUE_HOVER: u32 = 0x409cff;
    pub const ACCENT_BLUE_MUTED: u32 = 0x1963a8;
    pub const SUCCESS: u32 = 0x30d158;
    pub const WARNING: u32 = 0xffd60a;
    pub const DANGER: u32 = 0xff453a;

    // Terminal canvas (deep black background from gallery showcase)
    pub const TERMINAL_BG: u32 = 0x0c0f13;
    pub const TERMINAL_FG: u32 = 0xf5f5f7;

    // Geometry
    pub const WINDOW_RADIUS: f32 = 12.0;
    pub const PANEL_RADIUS: f32 = 10.0;
    pub const CONTROL_RADIUS: f32 = 8.0;
    pub const CONTROL_HEIGHT: f32 = 32.0;
    pub const SIDEBAR_WIDTH: f32 = 184.0;
    pub const SIDEBAR_RAIL_WIDTH: f32 = 56.0;
    pub const ROW_HEIGHT: f32 = 40.0;
}

// Convenient helper constructors
#[inline]
pub fn neutral_badge_colors() -> (Rgba, Rgba) {
    (rgb(ShellumiTheme::SURFACE_HOVER), text_primary())
}

pub fn window_bg() -> Rgba {
    rgb(ShellumiTheme::WINDOW_BG)
}

#[inline]
pub fn content_bg() -> Rgba {
    rgb(ShellumiTheme::CONTENT_BG)
}

#[inline]
pub fn sidebar_bg() -> Rgba {
    rgb(ShellumiTheme::SIDEBAR_BG)
}

#[inline]
pub fn toolbar_bg() -> Rgba {
    rgb(ShellumiTheme::TOOLBAR_BG)
}

#[inline]
pub fn surface() -> Rgba {
    rgb(ShellumiTheme::SURFACE)
}

#[inline]
pub fn surface_hover() -> Rgba {
    rgb(ShellumiTheme::SURFACE_HOVER)
}

#[inline]
pub fn input_bg() -> Rgba {
    rgb(ShellumiTheme::INPUT_BG)
}

#[inline]
pub fn separator() -> Rgba {
    rgb(ShellumiTheme::SEPARATOR)
}

#[inline]
pub fn text_primary() -> Rgba {
    rgb(ShellumiTheme::TEXT_PRIMARY)
}

#[inline]
pub fn text_secondary() -> Rgba {
    rgb(ShellumiTheme::TEXT_SECONDARY)
}

#[inline]
pub fn text_tertiary() -> Rgba {
    rgb(ShellumiTheme::TEXT_TERTIARY)
}

#[inline]
pub fn accent_blue() -> Rgba {
    rgb(ShellumiTheme::ACCENT_BLUE)
}

#[inline]
pub fn accent_blue_hover() -> Rgba {
    rgb(ShellumiTheme::ACCENT_BLUE_HOVER)
}

#[inline]
pub fn success() -> Rgba {
    rgb(ShellumiTheme::SUCCESS)
}

#[inline]
pub fn warning() -> Rgba {
    rgb(ShellumiTheme::WARNING)
}

#[inline]
pub fn danger() -> Rgba {
    rgb(ShellumiTheme::DANGER)
}

// Reusable macOS dark UI primitives matching gpui_macos_dark_gallery
pub fn heading(name: impl Into<SharedString>, detail: impl Into<SharedString>) -> Div {
    div()
        .flex()
        .flex_col()
        .gap_1()
        .child(
            div()
                .text_xl()
                .font_weight(FontWeight::SEMIBOLD)
                .text_color(rgb(ShellumiTheme::TEXT_PRIMARY))
                .child(name.into()),
        )
        .child(
            div()
                .text_sm()
                .text_color(rgb(ShellumiTheme::TEXT_SECONDARY))
                .child(detail.into()),
        )
}

pub fn subheader(text: impl Into<SharedString>) -> Div {
    div()
        .mt_3()
        .mb_2()
        .font_weight(FontWeight::SEMIBOLD)
        .text_sm()
        .text_color(rgb(ShellumiTheme::TEXT_PRIMARY))
        .child(text.into())
}

pub fn card(child: impl IntoElement) -> Div {
    div()
        .w_full()
        .bg(rgb(ShellumiTheme::SURFACE))
        .border_1()
        .border_color(rgb(ShellumiTheme::BORDER))
        .rounded(px(ShellumiTheme::PANEL_RADIUS))
        .p_3()
        .child(child)
}

pub fn caption(text: impl Into<SharedString>) -> Div {
    div()
        .text_sm()
        .text_color(rgb(ShellumiTheme::TEXT_SECONDARY))
        .child(text.into())
}

pub fn pill(text: impl Into<SharedString>) -> Div {
    div()
        .px_2()
        .py_1()
        .rounded_md()
        .bg(rgb(ShellumiTheme::INPUT_BG))
        .text_xs()
        .text_color(rgb(ShellumiTheme::TEXT_SECONDARY))
        .child(text.into())
}

pub fn item(title: impl Into<SharedString>, meta: impl Into<SharedString>) -> Div {
    div()
        .flex()
        .flex_col()
        .gap_1()
        .child(
            div()
                .text_color(rgb(ShellumiTheme::TEXT_PRIMARY))
                .font_weight(FontWeight::MEDIUM)
                .child(title.into()),
        )
        .child(caption(meta))
}

pub fn glyph_badge(glyph: impl Into<SharedString>, bg: u32, fg: u32) -> Div {
    div()
        .w(px(32.0))
        .h(px(32.0))
        .rounded_md()
        .bg(rgb(bg))
        .flex()
        .items_center()
        .justify_center()
        .text_color(rgb(fg))
        .child(glyph.into())
}

/// Compatibility name for existing feature views during migration.
pub type MacTheme = ShellumiTheme;

#[cfg(test)]
mod scheme_tests {
    use super::*;

    #[test]
    fn theme_palette_resolves_semantic_colors_and_preserves_other_rgb() {
        assert_eq!(
            resolve_app_color(AppScheme::Light, ShellumiTheme::TEXT_PRIMARY),
            0x182333
        );
        assert_eq!(
            resolve_app_color(AppScheme::Dark, ShellumiTheme::CONTENT_BG),
            ShellumiTheme::CONTENT_BG
        );
        assert_eq!(resolve_app_color(AppScheme::Midnight, 0x123456), 0x123456);
        for scheme in AppScheme::ALL {
            assert_eq!(AppScheme::from_id(scheme.id()), Some(scheme));
        }
    }
}

#[cfg(test)]
mod preview_tests {
    use super::*;

    #[test]
    fn window_preview_resolves_system_and_restores_surrounding_theme() {
        WindowThemePreview::new(AppScheme::Midnight, false).scope(|| {
            assert_eq!(AppScheme::current(), AppScheme::Midnight);
            WindowThemePreview::new(AppScheme::System, true).scope(|| {
                assert_eq!(AppScheme::current(), AppScheme::System);
                assert_eq!(AppScheme::current().effective(), AppScheme::Light);
            });
            WindowThemePreview::new(AppScheme::System, false).scope(|| {
                assert_eq!(AppScheme::current().effective(), AppScheme::Dark);
            });
            assert_eq!(AppScheme::current(), AppScheme::Midnight);
        });
        assert!(WINDOW_PREVIEW.get().is_none());
    }
}
