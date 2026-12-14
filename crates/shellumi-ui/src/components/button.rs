#![allow(dead_code, clippy::new_ret_no_self)]
//! Standard button primitives using shared cross-platform design tokens.

use super::action_icon::ActionIcon;
use crate::theme::{rgb, AppScheme, ShellumiTheme};
use gpui::{
    div, prelude::*, px, AnyElement, Context, Div, ElementId, IntoElement, ParentElement, Render,
    SharedString, Stateful, Window,
};

/// A reusable tooltip component for icon buttons and actions.
pub struct AppTooltip(pub SharedString);

impl Render for AppTooltip {
    fn render(&mut self, _: &mut Window, _: &mut Context<Self>) -> impl IntoElement {
        div()
            .px_2()
            .py_1()
            .rounded_md()
            .bg(rgb(ShellumiTheme::SURFACE_HOVER))
            .text_xs()
            .text_color(rgb(ShellumiTheme::TEXT_PRIMARY))
            .child(self.0.clone())
    }
}

/// Visual styling variants for buttons.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ButtonVariant {
    /// High-contrast primary action button (System Blue).
    Primary,
    /// Standard secondary action button (Surface Gray).
    Secondary,
    /// Dangerous destructive action button (Danger Red).
    Danger,
    /// Borderless subtle button for inline toolbars.
    Ghost,
}

/// Sizing scales for buttons.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ButtonSize {
    Sm,
    Md,
    Lg,
}

/// Explicit foreground/background pairs. Never resolve literal button colors through
/// the legacy RGB theme adapter: foreground and background must change together.
#[derive(Clone, Copy)]
struct ButtonColors {
    background: u32,
    hover: u32,
    pressed: u32,
    foreground: u32,
    border: u32,
    focus: u32,
}

#[derive(Clone, Copy)]
struct ButtonPalette {
    secondary: ButtonColors,
    selected: ButtonColors,
    disabled: ButtonColors,
}

impl ButtonPalette {
    fn for_scheme(scheme: AppScheme) -> Self {
        let (base, hover, pressed, fg, border, selected, sh, sp, sf, disabled, df, focus) =
            match scheme.effective() {
                AppScheme::Light => (
                    0xffffff, 0xeaf0f7, 0xdce5f0, 0x182333, 0x8492a3, 0xdceafd, 0xcbdff8, 0xb9d3f3,
                    0x123f76, 0xe9edf2, 0x596879, 0x0759b5,
                ),
                AppScheme::Midnight => (
                    0x243249, 0x31415a, 0x3e4f69, 0xe7edf8, 0x8192ab, 0x284b73, 0x335a83, 0x3a638e,
                    0xffffff, 0x1a2537, 0x99a9c1, 0x8cc1ff,
                ),
                _ => (
                    0x323236, 0x404047, 0x4b4c54, 0xf5f5f7, 0x777b86, 0x243d58, 0x304c6d, 0x395879,
                    0xeaf3ff, 0x242426, 0x989ba5, 0x78b5ff,
                ),
            };
        Self {
            secondary: ButtonColors {
                background: base,
                hover,
                pressed,
                foreground: fg,
                border,
                focus,
            },
            selected: ButtonColors {
                background: selected,
                hover: sh,
                pressed: sp,
                foreground: sf,
                border: focus,
                focus,
            },
            disabled: ButtonColors {
                background: disabled,
                hover: disabled,
                pressed: disabled,
                foreground: df,
                border,
                focus,
            },
        }
    }

    fn colors(self, variant: ButtonVariant, selected: bool) -> ButtonColors {
        match (variant, selected) {
            (ButtonVariant::Primary, _) => ButtonColors {
                background: 0x0969d3,
                hover: 0x0759b5,
                pressed: 0x064b98,
                foreground: 0xffffff,
                border: 0x0969d3,
                focus: self.secondary.focus,
            },
            (ButtonVariant::Danger, _) => ButtonColors {
                background: 0xb4232b,
                hover: 0x9e1b24,
                pressed: 0x85151d,
                foreground: 0xffffff,
                border: 0xb4232b,
                focus: self.secondary.focus,
            },
            (_, true) => self.selected,
            _ => self.secondary,
        }
    }
}

impl ButtonSize {
    fn metrics(self) -> (f32, f32, f32) {
        if crate::density::is_compact() {
            return match self {
                Self::Sm => (22.0, 6.0, 0.72),
                Self::Md => (25.0, 8.0, 0.77),
                Self::Lg => (28.0, 10.0, 0.82),
            };
        }
        match self {
            Self::Sm => (26.0, 8.0, 0.75),
            Self::Md => (32.0, 12.0, 0.875),
            Self::Lg => (38.0, 16.0, 1.0),
        }
    }
}

/// A standard design-system button. Feature owners attach the action.
pub struct AppButton;

impl AppButton {
    pub fn new(
        id: impl Into<ElementId>,
        label: impl Into<SharedString>,
        variant: ButtonVariant,
    ) -> Stateful<Div> {
        Self::sized(id, label, variant, ButtonSize::Md)
    }

    pub fn sized(
        id: impl Into<ElementId>,
        label: impl Into<SharedString>,
        variant: ButtonVariant,
        size: ButtonSize,
    ) -> Stateful<Div> {
        Self::control(id, variant, size, false).child(label.into())
    }

    /// Labeled action with a monochrome icon inheriting its semantic foreground.
    pub fn with_icon(
        id: impl Into<ElementId>,
        label: impl Into<SharedString>,
        variant: ButtonVariant,
        icon: ActionIcon,
    ) -> Stateful<Div> {
        Self::with_icon_sized(id, label, variant, ButtonSize::Md, icon)
    }

    pub fn with_icon_sized(
        id: impl Into<ElementId>,
        label: impl Into<SharedString>,
        variant: ButtonVariant,
        size: ButtonSize,
        icon: ActionIcon,
    ) -> Stateful<Div> {
        Self::control(id, variant, size, false)
            .child(icon.render())
            .child(label.into())
    }

    /// Shared surface for text, icon+text, icon-only, and selected toolbar controls.
    pub fn control(
        id: impl Into<ElementId>,
        variant: ButtonVariant,
        size: ButtonSize,
        selected: bool,
    ) -> Stateful<Div> {
        let colors = ButtonPalette::for_scheme(AppScheme::current()).colors(variant, selected);
        let ghost = variant == ButtonVariant::Ghost && !selected;
        Self::control_style(id, size, colors, ghost)
    }

    pub(crate) fn destructive_outline(id: impl Into<ElementId>, size: ButtonSize) -> Stateful<Div> {
        let scheme = AppScheme::current();
        let (border, foreground, hover, pressed) = if scheme.effective() == AppScheme::Light {
            (0xb4232b, 0xa41d25, 0xfde5e5, 0xf6c7ca)
        } else {
            (0xe27a81, 0xffb4b8, 0x55262e, 0x72323d)
        };
        Self::control_style(
            id,
            size,
            ButtonColors {
                background: 0,
                hover,
                pressed,
                foreground,
                border,
                focus: ButtonPalette::for_scheme(scheme).secondary.focus,
            },
            true,
        )
        .border_color(gpui::rgb(border))
    }

    fn control_style(
        id: impl Into<ElementId>,
        size: ButtonSize,
        colors: ButtonColors,
        transparent: bool,
    ) -> Stateful<Div> {
        let (height, padding, font_size) = size.metrics();
        let background = if transparent {
            gpui::rgba(0x00000000)
        } else {
            gpui::rgb(colors.background)
        };
        let border = if transparent {
            gpui::rgba(0x00000000)
        } else {
            gpui::rgb(colors.border)
        };
        div()
            .id(id)
            .h(px(height))
            .flex_shrink_0()
            .px(px(padding))
            .rounded(px(ShellumiTheme::CONTROL_RADIUS))
            .border_1()
            .border_color(border)
            .bg(background)
            .text_color(gpui::rgb(colors.foreground))
            .text_size(gpui::rems(font_size))
            .font_weight(gpui::FontWeight::MEDIUM)
            .flex()
            .items_center()
            .justify_center()
            .gap_1p5()
            .cursor_pointer()
            .hover(move |s| {
                s.bg(gpui::rgb(colors.hover))
                    .border_color(gpui::rgb(colors.border))
                    .text_color(gpui::rgb(colors.foreground))
            })
            .active(move |s| {
                s.bg(gpui::rgb(colors.pressed))
                    .border_color(gpui::rgb(colors.focus))
                    .text_color(gpui::rgb(colors.foreground))
            })
            .focus(move |s| s.border_color(gpui::rgb(colors.focus)))
    }

    /// Shared responsive toolbar control. Compact mode preserves the icon,
    /// selected state, action and full label as a tooltip.
    pub fn responsive_toolbar(
        id: impl Into<ElementId>,
        icon: impl IntoElement,
        label: impl Into<SharedString>,
        variant: ButtonVariant,
        selected: bool,
        compact: bool,
    ) -> Stateful<Div> {
        let label = label.into();
        let tooltip = label.clone();
        let button = Self::control(id, variant, ButtonSize::Md, selected)
            .tooltip(move |_, cx| cx.new(|_| AppTooltip(tooltip.clone())).into())
            .child(icon);
        if compact {
            button.w(px(32.0)).px_0()
        } else {
            button.child(label)
        }
    }

    /// Low-profile, icon-only toolbar action with its full label on hover.
    pub fn compact_toolbar(
        id: impl Into<ElementId>,
        icon: impl IntoElement,
        label: impl Into<SharedString>,
        variant: ButtonVariant,
        selected: bool,
    ) -> Stateful<Div> {
        let tooltip = label.into();
        Self::control(id, variant, ButtonSize::Sm, selected)
            .w(px(26.0))
            .px_0()
            .tooltip(move |_, cx| cx.new(|_| AppTooltip(tooltip.clone())).into())
            .child(icon)
    }

    pub fn toolbar(id: impl Into<ElementId>, selected: bool) -> Stateful<Div> {
        Self::control(id, ButtonVariant::Secondary, ButtonSize::Md, selected).px_2()
    }

    /// Disabled actions have no click listener, hover, or pressed styling.
    pub fn disabled(label: impl Into<SharedString>, size: ButtonSize) -> Div {
        Self::disabled_action(label, size, None)
    }

    pub fn disabled_action(
        label: impl Into<SharedString>,
        size: ButtonSize,
        icon: Option<ActionIcon>,
    ) -> Div {
        let (height, padding, font_size) = size.metrics();
        let colors = ButtonPalette::for_scheme(AppScheme::current()).disabled;
        div()
            .h(px(height))
            .px(px(padding))
            .rounded(px(ShellumiTheme::CONTROL_RADIUS))
            .border_1()
            .border_color(gpui::rgb(colors.border))
            .bg(gpui::rgb(colors.background))
            .text_color(gpui::rgb(colors.foreground))
            .text_size(gpui::rems(font_size))
            .flex()
            .items_center()
            .justify_center()
            .cursor_not_allowed()
            .gap_1p5()
            .children(icon.map(ActionIcon::render))
            .child(label.into())
    }
}

/// Compact icon-only button with the same palette and interaction styles.
pub struct IconButton;

impl IconButton {
    pub fn new(
        id: impl Into<ElementId>,
        icon: impl Into<AnyElement>,
        tooltip: impl Into<SharedString>,
    ) -> Stateful<Div> {
        Self::styled(id, icon, tooltip, ButtonVariant::Ghost, false)
    }

    pub fn styled(
        id: impl Into<ElementId>,
        icon: impl Into<AnyElement>,
        tooltip: impl Into<SharedString>,
        variant: ButtonVariant,
        selected: bool,
    ) -> Stateful<Div> {
        let tt: SharedString = tooltip.into();
        AppButton::control(id, variant, ButtonSize::Md, selected)
            .w(px(32.0))
            .px_0()
            .tooltip(move |_, cx| cx.new(|_| AppTooltip(tt.clone())).into())
            .child(icon.into())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn luminance(rgb: u32) -> f64 {
        let channel = |shift| {
            let value = f64::from((rgb >> shift) & 255_u32) / 255.0;
            if value <= 0.04045 {
                value / 12.92
            } else {
                ((value + 0.055) / 1.055).powf(2.4)
            }
        };
        0.2126 * channel(16) + 0.7152 * channel(8) + 0.0722 * channel(0)
    }

    fn contrast(a: u32, b: u32) -> f64 {
        let a = luminance(a);
        let b = luminance(b);
        (a.max(b) + 0.05) / (a.min(b) + 0.05)
    }

    #[test]
    fn button_text_contrast_is_at_least_4_5_for_every_state_and_theme() {
        for scheme in AppScheme::ALL {
            let palette = ButtonPalette::for_scheme(scheme);
            for variant in [
                ButtonVariant::Primary,
                ButtonVariant::Secondary,
                ButtonVariant::Danger,
                ButtonVariant::Ghost,
            ] {
                for selected in [false, true] {
                    let colors = palette.colors(variant, selected);
                    for bg in [colors.background, colors.hover, colors.pressed] {
                        assert!(
                            contrast(bg, colors.foreground) >= 4.5,
                            "{scheme:?} {variant:?} selected={selected}"
                        );
                    }
                }
            }
            assert!(contrast(palette.disabled.background, palette.disabled.foreground) >= 4.5);
            assert!(contrast(palette.secondary.background, palette.secondary.border) >= 3.0);
            assert_ne!(palette.secondary.background, palette.secondary.hover);
            assert_ne!(palette.secondary.hover, palette.secondary.pressed);
        }
    }
}
