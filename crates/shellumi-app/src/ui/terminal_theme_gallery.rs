//! Settings, onboarding and terminal tools share the same palette picker.
use crate::terminal_theme::Palette;
use gpui::{div, prelude::*, px, Context, Div, FocusHandle, FontWeight};
use shellumi_storage::desktop::{TerminalFont, TerminalTheme, TerminalThemeCategory};
use shellumi_ui::{
    components::{
        button::{AppButton, ButtonSize, ButtonVariant},
        palette_card::{palette_card, PaletteSwatch},
    },
    theme::{rgb, ShellumiTheme as Theme},
};

pub(crate) struct GalleryFocus {
    categories: Vec<FocusHandle>,
    pub(crate) themes: Vec<FocusHandle>,
}

impl GalleryFocus {
    pub(crate) fn new(cx: &gpui::App) -> Self {
        let handles = |n| (0..n).map(|_| cx.focus_handle().tab_stop(true)).collect();
        Self {
            categories: handles(TerminalThemeCategory::ALL.len()),
            themes: handles(TerminalTheme::ALL.len()),
        }
    }
}

#[cfg(feature = "monitoring-acceptance")]
pub(crate) type CardBounds =
    std::rc::Rc<std::cell::RefCell<Vec<Option<gpui::Bounds<gpui::Pixels>>>>>;

pub(crate) struct Gallery<'a, V> {
    pub(crate) id: &'static str,
    pub(crate) selected: TerminalTheme,
    pub(crate) category: TerminalThemeCategory,
    pub(crate) columns: usize,
    pub(crate) compact: bool,
    pub(crate) focus: &'a GalleryFocus,
    pub(crate) choose_category: fn(&mut V, TerminalThemeCategory, &mut Context<V>),
    pub(crate) choose_theme: fn(&mut V, TerminalTheme, &mut Context<V>),
    #[cfg(feature = "monitoring-acceptance")]
    pub(crate) bounds: Option<&'a CardBounds>,
}

impl<V: 'static> Gallery<'_, V> {
    pub(crate) fn render(self, cx: &mut Context<V>) -> Div {
        let mut tabs = div().w_full().min_w_0().flex().flex_wrap().gap_1p5();
        let category_action = self.choose_category;
        let theme_action = self.choose_theme;
        for (index, category) in TerminalThemeCategory::ALL.into_iter().enumerate() {
            tabs = tabs.child(
                AppButton::control(
                    (
                        gpui::SharedString::from(format!("{}-category", self.id)),
                        index,
                    ),
                    ButtonVariant::Secondary,
                    ButtonSize::Sm,
                    self.category == category,
                )
                .track_focus(&self.focus.categories[index])
                .child(category.label())
                .on_click(cx.listener(move |model, _, _, cx| category_action(model, category, cx)))
                .on_key_down(cx.listener(
                    move |model, ev: &gpui::KeyDownEvent, _, cx| {
                        if activates(ev) {
                            category_action(model, category, cx);
                            cx.stop_propagation();
                        }
                    },
                )),
            );
        }
        let entries: Vec<_> = TerminalTheme::ALL
            .into_iter()
            .enumerate()
            .filter(|(_, theme)| theme.category() == self.category)
            .collect();
        let count = entries.len();
        let mut grid = div()
            .w_full()
            .min_w_0()
            .flex()
            .flex_col()
            .gap_2()
            .child(tabs)
            .child(
                div()
                    .flex()
                    .items_center()
                    .justify_between()
                    .gap_2()
                    .child(
                        div()
                            .font_weight(FontWeight::SEMIBOLD)
                            .text_sm()
                            .child(self.category.label()),
                    )
                    .child(
                        div()
                            .text_xs()
                            .text_color(rgb(Theme::TEXT_SECONDARY))
                            .child(format!("{count} themes")),
                    ),
            );
        let columns = self.columns.max(1);
        for chunk in entries.chunks(columns) {
            let mut row = div().w_full().min_w_0().flex().gap_2();
            for &(index, theme) in chunk {
                let palette = Palette::from(theme);
                let card = palette_card(
                    (gpui::SharedString::from(self.id), index),
                    theme.label(),
                    PaletteSwatch {
                        background: palette.background,
                        foreground: palette.foreground,
                        cursor: palette.cursor,
                        accents: std::array::from_fn(|i| palette.ansi[i + 1]),
                    },
                    self.selected == theme,
                    self.compact,
                )
                .relative()
                .track_focus(&self.focus.themes[index])
                .on_click(cx.listener(move |model, _, _, cx| theme_action(model, theme, cx)))
                .on_key_down(cx.listener(
                    move |model, ev: &gpui::KeyDownEvent, _, cx| {
                        if activates(ev) {
                            theme_action(model, theme, cx);
                            cx.stop_propagation();
                        }
                    },
                ));
                #[cfg(feature = "monitoring-acceptance")]
                let card = if let Some(bounds) = self.bounds {
                    let bounds = bounds.clone();
                    card.child(
                        gpui::canvas(
                            move |rect, _, _| bounds.borrow_mut()[index] = Some(rect),
                            |_, (), _, _| {},
                        )
                        .absolute()
                        .inset_0(),
                    )
                } else {
                    card
                };
                row = row.child(card);
            }
            row = row.children((chunk.len()..columns).map(|_| div().min_w_0().flex_1()));
            grid = grid.child(row);
        }
        grid
    }
}

fn activates(event: &gpui::KeyDownEvent) -> bool {
    matches!(event.keystroke.key.as_str(), "space" | "enter") && !event.is_held
}

pub(crate) fn prompt_preview(
    theme: TerminalTheme,
    font: TerminalFont,
    font_size: u16,
    line_height: u16,
) -> Div {
    let palette = Palette::from(theme);
    let size = f32::from(font_size);
    let line_height = size * (f32::from(line_height) / 100.0);
    div()
        .w_full()
        .min_w_0()
        .flex_shrink_0()
        .rounded_lg()
        .bg(gpui::rgb(palette.background))
        .text_color(gpui::rgb(palette.foreground))
        .p_3()
        .flex()
        .flex_col()
        .gap_2()
        .child(
            div()
                .flex()
                .items_center()
                .justify_between()
                .gap_2()
                .text_xs()
                .font_weight(FontWeight::SEMIBOLD)
                .child("Terminal preview")
                .child(div().min_w_0().truncate().child(theme.label())),
        )
        .child(
            div()
                .min_w_0()
                .truncate()
                .font_family(crate::terminal_fonts::effective(font))
                .text_size(px(size))
                .line_height(px(line_height))
                .child("admin@server:~$  ls -la  \u{e0b0} \u{f07b}  0123456789"),
        )
        .child(
            div()
                .min_w_0()
                .flex()
                .gap(px(3.0))
                .children(palette.ansi.map(|color| {
                    div()
                        .flex_1()
                        .min_w_0()
                        .max_w(px(16.0))
                        .h(px(8.0))
                        .rounded_sm()
                        .bg(gpui::rgb(color))
                })),
        )
}
