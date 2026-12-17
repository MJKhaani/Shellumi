#![allow(dead_code)]
//! Standard form controls and structured field containers.

use crate::theme::{danger, rgb, text_primary, text_secondary, ShellumiTheme};
use gpui::{
    div, prelude::*, px, AnyElement, Div, ElementId, IntoElement, ParentElement, SharedString,
    Stateful,
};

/// A logical form section inside an inspector or full-page editor.
pub fn form_section(
    title: impl Into<SharedString>,
    description: Option<impl Into<SharedString>>,
    content: impl IntoElement,
) -> Div {
    let mut s = div().w_full().min_w_0().flex().flex_col().gap_2().child(
        div()
            .text_sm()
            .font_weight(gpui::FontWeight::SEMIBOLD)
            .text_color(text_primary())
            .child(title.into()),
    );

    if let Some(desc) = description {
        s = s.child(
            div()
                .text_xs()
                .text_color(text_secondary())
                .child(desc.into()),
        );
    }

    s.child(content)
}

/// A simple form section with just a title and content.
pub fn simple_section(title: impl Into<SharedString>, content: impl IntoElement) -> Div {
    form_section(title, None::<SharedString>, content)
}

/// A simple form field with just a label and input widget.
pub fn simple_field(label: impl Into<SharedString>, input_widget: impl IntoElement) -> Div {
    form_field(
        label,
        false,
        input_widget,
        None::<SharedString>,
        None::<SharedString>,
    )
}

/// A required field uses the same layout and validation styling as an optional field.
pub fn required_field(label: impl Into<SharedString>, input_widget: impl IntoElement) -> Div {
    form_field(
        label,
        true,
        input_widget,
        None::<SharedString>,
        None::<SharedString>,
    )
}

/// A select-only combo box trigger. The feature owns the selection and draft state.
pub fn combo_box_trigger(
    id: impl Into<ElementId>,
    value: impl Into<SharedString>,
    expanded: bool,
) -> Stateful<Div> {
    div()
        .id(id)
        .w_full()
        .min_w_0()
        .h(px(crate::density::field_height(
            ShellumiTheme::CONTROL_HEIGHT,
        )))
        .flex()
        .items_center()
        .gap_2()
        .px_3()
        .rounded(px(ShellumiTheme::CONTROL_RADIUS))
        .border_1()
        .border_color(if expanded {
            crate::theme::accent_blue()
        } else {
            rgb(ShellumiTheme::BORDER)
        })
        .bg(rgb(ShellumiTheme::INPUT_BG))
        .cursor_pointer()
        .hover(|style| style.bg(rgb(ShellumiTheme::SURFACE_HOVER)))
        .child(
            div()
                .flex_1()
                .min_w_0()
                .overflow_hidden()
                .whitespace_nowrap()
                .when(crate::density::is_compact(), |s| {
                    s.text_size(crate::density::input_text_size())
                })
                .when(!crate::density::is_compact(), |s| s.text_sm())
                .text_color(text_primary())
                .child(value.into()),
        )
        .child(
            div()
                .flex_shrink_0()
                .text_color(text_secondary())
                .child(if expanded { "▴" } else { "▾" }),
        )
}

/// A combo box option with a stable feature-provided identifier.
pub fn combo_box_option(
    id: impl Into<ElementId>,
    label: impl Into<SharedString>,
    selected: bool,
) -> Stateful<Div> {
    div()
        .id(id)
        .w_full()
        .min_w_0()
        .min_h(px(crate::density::field_height(30.0)))
        .flex_shrink_0()
        .flex()
        .items_center()
        .gap_2()
        .px_2()
        .rounded_md()
        .cursor_pointer()
        .bg(if selected {
            rgb(ShellumiTheme::SURFACE_ACTIVE)
        } else {
            rgb(ShellumiTheme::SURFACE)
        })
        .hover(|style| style.bg(rgb(ShellumiTheme::SURFACE_HOVER)))
        .justify_between()
        .text_color(text_primary())
        .child(
            div()
                .when(crate::density::is_compact(), |s| {
                    s.text_size(crate::density::input_text_size())
                })
                .when(!crate::density::is_compact(), |s| s.text_sm())
                .child(label.into()),
        )
        .child(div().flex_shrink_0().child(if selected { "✓" } else { "" }))
}

/// Render a floating menu in a deferred layer so choices never change the
/// form's height or move its footer. GPUI snaps the menu to the window bounds.
pub fn combo_box(trigger: impl IntoElement, menu: Option<Stateful<Div>>, menu_width: f32) -> Div {
    let mut root = div().relative().w_full().min_w_0().child(trigger);
    if let Some(menu) = menu {
        root = root.child(
            gpui::deferred(
                gpui::anchored()
                    .offset(gpui::point(
                        px(0.0),
                        px(crate::density::field_height(ShellumiTheme::CONTROL_HEIGHT) + 4.0),
                    ))
                    .snap_to_window()
                    .child(
                        menu.w(px(menu_width))
                            .max_h(px(252.0))
                            .overflow_y_scroll()
                            .occlude()
                            .p_1()
                            .rounded_md()
                            .border_1()
                            .border_color(rgb(ShellumiTheme::BORDER))
                            .bg(rgb(ShellumiTheme::SURFACE))
                            .shadow_lg()
                            .flex()
                            .flex_col()
                            .gap_0p5(),
                    ),
            )
            .with_priority(2),
        );
    }
    root
}

/// A list attached to its field in the inspector's scrollable form. Unlike
/// a floating combo menu, it never covers neighboring fields or the footer.
pub fn inline_picker(trigger: impl IntoElement, options: Option<Stateful<Div>>) -> Div {
    div()
        .w_full()
        .min_w_0()
        .flex()
        .flex_col()
        .gap_1()
        .child(trigger)
        .children(options.map(|list| {
            list.w_full()
                .min_w_0()
                .max_h(px(168.0))
                .overflow_y_scroll()
                .p_1()
                .rounded(px(ShellumiTheme::CONTROL_RADIUS))
                .border_1()
                .border_color(rgb(ShellumiTheme::BORDER))
                .bg(rgb(ShellumiTheme::SURFACE))
                .flex()
                .flex_col()
                .gap_0p5()
        }))
}

/// A trailing action drawn inside an input's frame. Reserve space for it
/// in the text editor so it never covers the text or insertion cursor.
pub fn input_trailing_action(input: impl IntoElement, action: impl IntoElement) -> Div {
    div().relative().w_full().min_w_0().child(input).child(
        div()
            .absolute()
            .top_0()
            .bottom_0()
            .right_1()
            .flex()
            .items_center()
            .child(action),
    )
}

/// A structured form field container with label, required indicator, input widget, and optional error.
pub fn form_field(
    label: impl Into<SharedString>,
    required: bool,
    input_widget: impl IntoElement,
    error: Option<impl Into<SharedString>>,
    helper: Option<impl Into<SharedString>>,
) -> Div {
    let mut field = div().w_full().min_w_0().flex().flex_col().gap_1();

    let mut label_row = div()
        .flex()
        .items_center()
        .gap_1()
        .text_xs()
        .font_weight(gpui::FontWeight::MEDIUM)
        .text_color(text_secondary())
        .child(label.into());

    if required {
        label_row = label_row.child(div().text_color(danger()).child("*"));
    }

    field = field.child(label_row);
    field = field.child(div().w_full().min_w_0().child(input_widget));

    if let Some(err) = error {
        field = field.child(validation_message(err));
    } else if let Some(help) = helper {
        field = field.child(
            div()
                .text_xs()
                .text_color(rgb(ShellumiTheme::TEXT_TERTIARY))
                .child(help.into()),
        );
    }

    field
}

/// An inline validation error message.
pub fn validation_message(message: impl Into<SharedString>) -> Div {
    div()
        .flex()
        .items_center()
        .gap_1()
        .text_xs()
        .text_color(danger())
        .child(message.into())
}

/// A standard toggle switch element.
pub fn toggle_switch(
    id: impl Into<ElementId>,
    enabled: bool,
    animate: bool,
    label: impl Into<SharedString>,
) -> Stateful<Div> {
    let contrast_label = switch_label(label).flex_1();
    div()
        .id(id)
        .w_full()
        .min_w_0()
        .flex()
        .items_center()
        .gap_2()
        .justify_between()
        .py_1()
        .child(contrast_label)
        .child(switch_indicator(enabled, animate))
}

/// An inline switch with its label beside it, for bounded forms.
pub fn inline_toggle_switch(
    id: impl Into<ElementId>,
    enabled: bool,
    animate: bool,
    label: impl Into<SharedString>,
) -> Stateful<Div> {
    let mut row = div()
        .id(id)
        .min_w_0()
        .max_w_full()
        .flex()
        .flex_shrink_0()
        .items_center()
        .gap_2()
        .py_1()
        .cursor_pointer()
        .child(switch_indicator(enabled, animate))
        // Measure the label as one line even during an intrinsic-size layout pass.
        .child(switch_label(label).whitespace_nowrap().overflow_hidden());
    row.style().align_self = Some(gpui::AlignSelf::FlexStart);
    row
}

fn switch_label(label: impl Into<SharedString>) -> Div {
    div()
        .min_w_0()
        .text_sm()
        .text_color(text_primary())
        .child(label.into())
}

#[derive(IntoElement)]
struct SwitchThumb(bool);

impl RenderOnce for SwitchThumb {
    fn render(self, window: &mut gpui::Window, cx: &mut gpui::App) -> impl IntoElement {
        use crate::motion::ThumbMotion;
        use std::{cell::Cell, time::Instant};

        let now = Instant::now();
        // The parent control's ElementId scopes this state to a single switch.
        let state = window.use_keyed_state("switch-thumb", cx, |_, _| {
            Cell::new(ThumbMotion::new(self.0, now))
        });
        let mut travel = state.read(cx).get();
        let (position, running) = travel.advance(self.0, now);
        state.read(cx).set(travel);
        if running {
            window.request_animation_frame();
        }
        switch_thumb(position)
    }
}

fn switch_thumb(position: f32) -> Div {
    div()
        .size(px(18.0))
        .rounded_full()
        .bg(rgb(0xffffff))
        .ml(px(2.0 + 16.0 * position))
}

fn switch_indicator(enabled: bool, animate: bool) -> Div {
    let bg_color = if enabled {
        crate::theme::accent_blue()
    } else {
        rgb(ShellumiTheme::SEPARATOR)
    };
    let thumb = if animate {
        SwitchThumb(enabled).into_any_element()
    } else {
        switch_thumb(if enabled { 1.0 } else { 0.0 }).into_any_element()
    };
    div()
        .w(px(38.0))
        .h(px(22.0))
        .flex_shrink_0()
        .rounded_full()
        .bg(bg_color)
        .flex()
        .items_center()
        .child(thumb)
}

/// A wrapping checkbox for explicit confirmation (including destructive actions).
pub fn checkbox_control(
    id: impl Into<ElementId>,
    checked: bool,
    label: impl Into<SharedString>,
) -> Stateful<Div> {
    div()
        .id(id)
        .w_full()
        .min_w_0()
        .flex()
        .items_start()
        .gap_2()
        .py_1()
        .cursor_pointer()
        .child(
            div()
                .size(px(18.0))
                .flex_shrink_0()
                .flex()
                .items_center()
                .justify_center()
                .rounded_sm()
                .border_1()
                .border_color(rgb(ShellumiTheme::BORDER))
                .bg(if checked {
                    crate::theme::accent_blue()
                } else {
                    rgb(ShellumiTheme::SURFACE)
                })
                .text_color(rgb(0xffffff))
                .child(if checked { "✓" } else { "" }),
        )
        .child(
            div()
                .flex_1()
                .min_w_0()
                .text_sm()
                .text_color(text_primary())
                .child(label.into()),
        )
}

/// A shared disclosure header. Feature controllers own expansion state.
pub fn disclosure_header(
    id: impl Into<ElementId>,
    title: impl Into<SharedString>,
    expanded: bool,
) -> Stateful<Div> {
    div()
        .id(id)
        .w_full()
        .min_w_0()
        .min_h(px(ShellumiTheme::CONTROL_HEIGHT))
        .flex()
        .items_center()
        .gap_2()
        .px_3()
        .py_1()
        .rounded(px(ShellumiTheme::CONTROL_RADIUS))
        .bg(rgb(ShellumiTheme::SURFACE))
        .hover(|style| style.bg(rgb(ShellumiTheme::SURFACE_HOVER)))
        .cursor_pointer()
        .child(
            div()
                .flex_1()
                .min_w_0()
                .text_sm()
                .text_color(text_primary())
                .child(title.into()),
        )
        .child(
            div()
                .flex_shrink_0()
                .text_color(text_secondary())
                .child(if expanded { "▾" } else { "▸" }),
        )
}

/// Compact danger notice used by existing inspector and wizard error paths.
pub fn error_notice(message: impl Into<SharedString>) -> Div {
    crate::components::notice::notice_card(
        crate::components::notice::NoticeKind::Error,
        None,
        message,
    )
}

/// Standard warning and information boxes.
pub fn inline_notice(
    icon: Option<AnyElement>,
    message: impl Into<SharedString>,
    is_warning: bool,
) -> Div {
    let kind = if is_warning {
        crate::components::notice::NoticeKind::Warning
    } else {
        crate::components::notice::NoticeKind::Info
    };
    crate::components::notice::notice_card(kind, icon, message)
}
