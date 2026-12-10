#![allow(dead_code, clippy::new_ret_no_self)]
//! Reusable InspectorShell container providing stable header, scrollable body, and sticky footer.

use crate::theme::{rgb, sidebar_bg, text_primary, text_secondary, ShellumiTheme};
use gpui::{
    div, prelude::*, px, AnyElement, Div, ElementId, IntoElement, ParentElement, SharedString,
};

/// The primary shell container for the Unified Inspector.
pub struct InspectorShell;

impl InspectorShell {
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
            .text_size(px(13.0))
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
            .p_3()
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
        let close_icon_glyph = if is_back { "←" } else { "✕" };
        div()
            .id(id)
            .w(px(24.0))
            .h(px(24.0))
            .rounded(px(ShellumiTheme::CONTROL_RADIUS))
            .flex()
            .items_center()
            .justify_center()
            .text_sm()
            .text_color(text_secondary())
            .cursor_pointer()
            .hover(|s| {
                s.bg(rgb(ShellumiTheme::SURFACE_HOVER))
                    .text_color(text_primary())
            })
            .on_click(cx.listener(listener))
            .child(close_icon_glyph)
            .into_any_element()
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
            .h(px(44.0))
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

    /// Build a standard inspector footer with primary and secondary action buttons.
    pub fn footer(
        primary_action: impl IntoElement,
        secondary_action: Option<impl IntoElement>,
        extra_left: Option<AnyElement>,
    ) -> Div {
        let mut left = div().flex().items_center().gap_2();
        if let Some(el) = extra_left {
            left = left.child(el);
        }

        let mut right = div().flex().items_center().gap_2();
        if let Some(sec) = secondary_action {
            right = right.child(sec);
        }
        right = right.child(primary_action);

        div()
            .min_h(px(46.0))
            .py_2()
            .px_3()
            .border_t_1()
            .border_color(rgb(ShellumiTheme::SEPARATOR))
            .flex()
            .items_center()
            .justify_between()
            .flex_wrap()
            .gap_2()
            .bg(rgb(ShellumiTheme::SURFACE))
            .child(left)
            .child(right)
    }
}
