//! Preview card for a named palette. The owner supplies colors and behavior.
use gpui::{div, prelude::*, px, rgb, Div, ElementId, FontWeight, SharedString, Stateful};

use super::button::{AppButton, AppTooltip, ButtonSize, ButtonVariant};

pub struct PaletteSwatch {
    pub background: u32,
    pub foreground: u32,
    pub cursor: u32,
    pub accents: [u32; 6],
}

pub fn palette_card(
    id: impl Into<ElementId>,
    label: impl Into<SharedString>,
    palette: PaletteSwatch,
    selected: bool,
    compact: bool,
) -> Stateful<Div> {
    let label = label.into();
    let full_name = label.clone();
    let swatch = div()
        .flex()
        .flex_col()
        .justify_center()
        .gap_1p5()
        .rounded_md()
        .border_1()
        .border_color(gpui::Hsla::from(rgb(palette.foreground)).opacity(0.22))
        .p_2()
        .h(px(if compact { 33.0 } else { 48.0 }))
        .when(compact, |s| s.w(px(76.0)).flex_shrink_0())
        .when(!compact, |s| s.w_full())
        .bg(rgb(palette.background))
        .child(
            div()
                .flex()
                .items_center()
                .gap_1()
                .child(
                    div()
                        .h(px(3.0))
                        .w(px(30.0))
                        .rounded_sm()
                        .bg(rgb(palette.foreground)),
                )
                .child(
                    div()
                        .h(px(7.0))
                        .w(px(3.0))
                        .rounded_sm()
                        .bg(rgb(palette.cursor)),
                ),
        )
        .child(
            div()
                .min_w_0()
                .flex()
                .gap_1()
                .children(palette.accents.map(|color| {
                    div()
                        .flex_1()
                        .min_w_0()
                        .h(px(4.0))
                        .rounded_sm()
                        .bg(rgb(color))
                })),
        );
    AppButton::control(id, ButtonVariant::Secondary, ButtonSize::Md, selected)
        .tooltip(move |_, cx| cx.new(|_| AppTooltip(full_name.clone())).into())
        .h(px(if compact { 48.0 } else { 86.0 }))
        .min_w_0()
        .flex_1()
        .p_2()
        .gap_1p5()
        .when(compact, |card| card.justify_start())
        .when(!compact, |card| card.flex_col().items_start())
        .child(swatch)
        .child(
            div()
                .flex()
                .min_w_0()
                .when(compact, |row| row.flex_1())
                .when(!compact, |row| row.w_full())
                .items_center()
                .gap_1()
                .child(
                    div()
                        .min_w_0()
                        .flex_1()
                        .truncate()
                        .text_xs()
                        .font_weight(FontWeight::SEMIBOLD)
                        .child(label),
                )
                // Reserve space in the unselected card too, to keep rows fixed.
                .child(
                    div()
                        .w(px(14.0))
                        .flex_shrink_0()
                        .text_right()
                        .opacity(if selected { 1.0 } else { 0.0 })
                        .child("✓"),
                ),
        )
}
