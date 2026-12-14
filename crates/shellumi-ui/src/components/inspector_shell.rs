#![allow(dead_code, clippy::new_ret_no_self)]
//! Reusable InspectorShell container providing stable header, scrollable body, and sticky footer.

use super::action_icon::ActionIcon;
use super::button::{AppButton, AppTooltip, ButtonSize, ButtonVariant};
use crate::theme::{rgb, sidebar_bg, text_primary, text_secondary, ShellumiTheme};
use gpui::{
    div, prelude::*, px, AnyElement, Div, ElementId, IntoElement, ParentElement, SharedString,
    Stateful,
};

/// The primary shell container for the Unified Inspector.
pub struct InspectorShell;

impl InspectorShell {
    /// Apply the geometry to the outer flex item, not just the inner panel.
    pub fn dock(width: Option<f32>, content: impl IntoElement) -> Div {
        let panel = div().h_full().min_h_0().child(content);
        if let Some(width) = width {
            panel
                .w(px(width))
                .min_w(px(width))
                .max_w(px(width))
                .flex_shrink_0()
        } else {
            panel.w_full().min_w_0()
        }
    }

    /// Create an inspector container.
    ///
    /// # Arguments
    /// * `header` - The sticky top header element.
    /// * `body` - The flexible, scrollable content region.
    /// * `footer` - The sticky bottom action bar.
    /// * `width` - Optional explicit width in logical pixels (defaults to full width of parent container).
    pub fn new(
        header: impl IntoElement,
        body: impl IntoElement,
        footer: Option<impl IntoElement>,
        width: Option<f32>,
    ) -> Div {
        let mut shell = div()
            .flex()
            .flex_col()
            .h_full()
            .text_size(px(12.0))
            .min_h_0()
            .min_w_0()
            .bg(sidebar_bg())
            .border_l_1()
            .border_color(rgb(ShellumiTheme::SEPARATOR));

        if let Some(w) = width {
            shell = shell.w(px(w)).min_w(px(w)).max_w(px(w)).flex_shrink_0();
        } else {
            shell = shell.w_full();
        }

        shell = shell.child(div().w_full().min_w_0().flex_shrink_0().child(header));

        // Body is flexible and independently scrollable (requires element id for scroll state)
        let scrollable_body = div()
            .id("inspector-body-scroll")
            .w_full()
            .min_w_0()
            .flex_1()
            .min_h_0()
            .overflow_y_scroll()
            .p_2p5()
            .child(div().w_full().min_w_0().child(body));

        shell = shell.child(scrollable_body);

        if let Some(f) = footer {
            shell = shell.child(div().w_full().flex_shrink_0().child(f));
        }

        shell
    }

    /// Build a standard inspector close/back button with attached click listener.
    pub fn close_button<V: 'static>(
        id: impl Into<ElementId>,
        is_back: bool,
        listener: impl Fn(&mut V, &gpui::ClickEvent, &mut gpui::Window, &mut gpui::Context<V>) + 'static,
        cx: &gpui::Context<V>,
    ) -> AnyElement {
        let (icon, label) = if is_back {
            (ActionIcon::Back, "Back")
        } else {
            (ActionIcon::Close, "Close")
        };
        AppButton::control(id, ButtonVariant::Ghost, ButtonSize::Sm, false)
            .w(px(22.0))
            .px_0()
            .tooltip(move |_, cx| cx.new(|_| AppTooltip(label.into())).into())
            .on_click(cx.listener(listener))
            .child(icon.render())
            .into_any_element()
    }

    /// Destructive saved-record action; the caller still owns confirmation.
    pub fn trash(id: impl Into<ElementId>, label: impl Into<SharedString>) -> Stateful<Div> {
        let label = label.into();
        let light =
            crate::theme::AppScheme::current().effective() == crate::theme::AppScheme::Light;
        let (border, foreground, hover, pressed) = if light {
            (0xb4232b, 0xa41d25, 0xfde5e5, 0xf6c7ca)
        } else {
            (0xe27a81, 0xffb4b8, 0x55262e, 0x72323d)
        };
        AppButton::control(id, ButtonVariant::Ghost, ButtonSize::Md, false)
            .w(px(25.0))
            .px_0()
            .border_color(gpui::rgb(border))
            .text_color(gpui::rgb(foreground))
            .hover(move |s| {
                s.bg(gpui::rgb(hover))
                    .border_color(gpui::rgb(border))
                    .text_color(gpui::rgb(foreground))
            })
            .active(move |s| {
                s.bg(gpui::rgb(pressed))
                    .border_color(gpui::rgb(border))
                    .text_color(gpui::rgb(foreground))
            })
            .tooltip(move |_, cx| cx.new(|_| AppTooltip(label.clone())).into())
            .child(ActionIcon::Trash.render())
    }

    /// Build a standard inspector header with title, subtitle/badge, actions, and close button.
    pub fn header(
        title: impl Into<SharedString>,
        subtitle: Option<impl Into<SharedString>>,
        badge: Option<AnyElement>,
        actions: Option<AnyElement>,
        close_button: Option<AnyElement>,
    ) -> Div {
        let mut left_content = div().flex().items_center().gap_2().flex_1().min_w_0();

        if let Some(b) = badge {
            left_content = left_content.child(b);
        }

        let mut title_column = div().flex_1().flex().flex_col().min_w_0();
        title_column = title_column.child(
            div()
                .text_sm()
                .font_weight(gpui::FontWeight::SEMIBOLD)
                .text_color(text_primary())
                .w_full()
                .truncate()
                .child(title.into()),
        );

        if let Some(sub) = subtitle {
            title_column = title_column.child(
                div()
                    .text_xs()
                    .text_color(text_secondary())
                    .w_full()
                    .truncate()
                    .child(sub.into()),
            );
        }

        left_content = left_content.child(title_column);

        let mut right_content = div().flex().items_center().gap_1().flex_shrink_0();
        if let Some(a) = actions {
            right_content = right_content.child(a);
        }
        if let Some(btn) = close_button {
            right_content = right_content.child(btn);
        }

        div()
            .h(px(38.0))
            .px_3()
            .border_b_1()
            .border_color(rgb(ShellumiTheme::SEPARATOR))
            .flex()
            .items_center()
            .justify_between()
            .gap_2()
            .bg(rgb(ShellumiTheme::SURFACE))
            .child(left_content)
            .child(right_content)
    }

    pub fn footer_surface() -> Div {
        div()
            .w_full()
            .p_2()
            .min_h(px(40.0))
            .border_t_1()
            .border_color(rgb(ShellumiTheme::SEPARATOR))
            .bg(rgb(ShellumiTheme::SURFACE))
    }

    /// Build a standard inspector footer with primary and secondary action buttons.
    pub fn footer(
        primary_action: impl IntoElement,
        secondary_action: Option<impl IntoElement>,
        extra_left: Option<AnyElement>,
    ) -> Div {
        Self::footer_actions(
            secondary_action
                .map(IntoElement::into_any_element)
                .into_iter()
                .chain(std::iter::once(primary_action.into_any_element())),
            extra_left,
        )
    }

    /// Lay out each control as its own flex item in the sticky footer.
    pub fn footer_actions(
        actions: impl IntoIterator<Item = AnyElement>,
        extra_left: Option<AnyElement>,
    ) -> Div {
        let mut left = div().flex().items_center().gap_2();
        if let Some(el) = extra_left {
            left = left.child(el);
        }

        let right = div()
            .flex_1()
            .min_w_0()
            .flex()
            .flex_wrap()
            .justify_end()
            .items_center()
            .gap_1p5()
            .children(actions);

        Self::footer_surface()
            .flex()
            .items_end()
            .justify_between()
            .gap_2()
            .child(left)
            .child(right)
    }
}
