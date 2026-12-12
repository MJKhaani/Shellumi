//! Semantic inline notices with bounded summaries and explicit diagnostic copying.

use crate::components::{
    action_icon::ActionIcon,
    button::{AppButton, AppTooltip, ButtonSize, ButtonVariant},
};
use crate::theme::{accent_blue, danger, rgb, success, text_primary, warning, ShellumiTheme};
use gpui::{div, prelude::*, px, AnyElement, ClipboardItem, Div, SharedString};
use std::hash::{DefaultHasher, Hash, Hasher};

const SUMMARY_LIMIT: usize = 180;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum NoticeKind {
    Error,
    Warning,
    Info,
    Success,
}

impl NoticeKind {
    fn title(self) -> &'static str {
        match self {
            Self::Error => "Error",
            Self::Warning => "Warning",
            Self::Info => "Information",
            Self::Success => "Success",
        }
    }

    fn color(self) -> gpui::Rgba {
        match self {
            Self::Error => danger(),
            Self::Warning => warning(),
            Self::Info => accent_blue(),
            Self::Success => success(),
        }
    }
}

/// Input must already be a secret-safe user-facing diagnostic. Never supply
/// raw credentials, response bodies, or command lines containing secrets.
pub fn safe_diagnostic(message: &str) -> String {
    let mut result = Vec::new();
    let mut in_private_key = false;
    for line in message.lines() {
        let lower = line.to_ascii_lowercase();
        if lower.contains("-----begin") && lower.contains("private key-----") {
            in_private_key = true;
            result.push("[REDACTED PRIVATE KEY]");
            continue;
        }
        if in_private_key {
            if lower.contains("-----end") && lower.contains("private key-----") {
                in_private_key = false;
            }
            continue;
        }
        if [
            "password=",
            "password:",
            "passphrase=",
            "passphrase:",
            "token=",
            "token:",
            "authorization:",
            "bearer ",
            "client_secret",
            "private_key=",
            "recovery_code=",
            "recovery code:",
            "secret=",
        ]
        .into_iter()
        .any(|pattern| lower.contains(pattern))
            || (lower.contains("://") && (lower.contains('@') || lower.contains('?')))
        {
            result.push("[REDACTED SENSITIVE DIAGNOSTIC LINE]");
        } else {
            result.push(line);
        }
    }
    result.join("\n")
}

fn preview(message: &str) -> String {
    let flattened = message.split_whitespace().collect::<Vec<_>>().join(" ");
    let mut chars = flattened.chars();
    let mut summary: String = chars.by_ref().take(SUMMARY_LIMIT).collect();
    if chars.next().is_some() {
        summary.push('…');
    }
    summary
}

/// Standard status card. Full sanitized diagnostics are copied only on request.
pub fn notice_card(
    kind: NoticeKind,
    icon: Option<AnyElement>,
    message: impl Into<SharedString>,
) -> Div {
    let message = message.into();
    let details = if kind == NoticeKind::Error {
        safe_diagnostic(message.as_ref())
    } else {
        message.to_string()
    };
    let summary = if kind == NoticeKind::Error {
        preview(&details)
    } else {
        details.clone()
    };
    let mut row = div().w_full().min_w_0().flex().items_start().gap_2();
    if let Some(icon) = icon {
        row = row.child(div().flex_shrink_0().child(icon));
    }
    row = row.child(
        div()
            .flex_1()
            .min_w_0()
            .flex()
            .flex_col()
            .gap_1()
            .child(
                div()
                    .text_xs()
                    .font_weight(gpui::FontWeight::SEMIBOLD)
                    .text_color(kind.color())
                    .child(kind.title()),
            )
            .child(
                div()
                    .w_full()
                    .min_w_0()
                    .text_xs()
                    .text_color(text_primary())
                    .child(summary),
            ),
    );
    let mut card = div()
        .w_full()
        .min_w_0()
        .flex()
        .flex_col()
        .gap_1()
        .p_2p5()
        .rounded(px(ShellumiTheme::CONTROL_RADIUS))
        .bg(rgb(ShellumiTheme::INPUT_BG))
        .border_1()
        .border_color(kind.color())
        .child(row);
    if kind == NoticeKind::Error {
        let mut hasher = DefaultHasher::new();
        details.hash(&mut hasher);
        let id = SharedString::from(format!("notice-copy-{:x}", hasher.finish()));
        card = card.child(div().flex().justify_end().child(
            AppButton::sized(id, "Copy full error", ButtonVariant::Ghost, ButtonSize::Sm).on_click(
                move |_, _, cx| {
                    cx.write_to_clipboard(ClipboardItem::new_string(details.clone()));
                },
            ),
        ));
    }
    card
}

/// Compact error feedback for a form or pinned toolbar. The full safe
/// diagnostic remains available from the copy action and on hover.
pub fn dismissible_inline_error(
    message: impl Into<SharedString>,
    on_dismiss: impl Fn(&gpui::ClickEvent, &mut gpui::Window, &mut gpui::App) + 'static,
) -> Div {
    let message = message.into();
    let details = safe_diagnostic(message.as_ref());
    let tooltip: SharedString = details.clone().into();
    div()
        .w_full()
        .min_w_0()
        .flex_shrink_0()
        .flex()
        .items_center()
        .gap_1()
        .px_1()
        .rounded(px(ShellumiTheme::CONTROL_RADIUS))
        .bg(rgb(ShellumiTheme::INPUT_BG))
        .border_1()
        .border_color(danger())
        .child(
            div()
                .id("inline-error-message")
                .flex_1()
                .min_w_0()
                .truncate()
                .text_xs()
                .text_color(danger())
                .child(preview(&details))
                .tooltip(move |_, cx| cx.new(|_| AppTooltip(tooltip.clone())).into()),
        )
        .child(
            AppButton::sized(
                "inline-error-copy",
                "Copy error",
                ButtonVariant::Ghost,
                ButtonSize::Sm,
            )
            .on_click(move |_, _, cx| {
                cx.write_to_clipboard(ClipboardItem::new_string(details.clone()));
            }),
        )
        .child(
            AppButton::compact_toolbar(
                "inline-error-dismiss",
                ActionIcon::Close.render(),
                "Dismiss error",
                ButtonVariant::Ghost,
                false,
            )
            .on_click(on_dismiss),
        )
}

/// Transient feedback belongs in normal layout flow, never over primary actions.
pub fn transient_notice(
    message: impl Into<SharedString>,
    on_dismiss: impl Fn(&gpui::ClickEvent, &mut gpui::Window, &mut gpui::App) + 'static,
) -> Div {
    transient_notice_visual(message).child(
        AppButton::sized(
            "dismiss-transient-notice",
            "Dismiss ×",
            ButtonVariant::Ghost,
            ButtonSize::Sm,
        )
        .on_click(on_dismiss),
    )
}

/// Visual-only counterpart so a disappearing notice cannot take focus or clicks.
pub fn transient_notice_visual(message: impl Into<SharedString>) -> Div {
    let message = message.into();
    div()
        .w_full()
        .h(px(36.0))
        .min_w_0()
        .flex_shrink_0()
        .flex()
        .items_center()
        .gap_2()
        .px_3()
        .py_1()
        .border_b_1()
        .border_color(accent_blue())
        .bg(rgb(ShellumiTheme::INPUT_BG))
        .child(
            div()
                .flex_1()
                .min_w_0()
                .truncate()
                .text_sm()
                .text_color(text_primary())
                .child(preview(&safe_diagnostic(message.as_ref()))),
        )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn preview_bounds_unicode_without_losing_full_diagnostic() {
        let details = "接続失敗\n".repeat(300);
        let safe = safe_diagnostic(&details);
        assert!(preview(&safe).chars().count() <= SUMMARY_LIMIT + 1);
        assert!(preview(&safe).ends_with('…'));
        assert!(safe.lines().count() > 200);
    }

    #[test]
    fn secrets_are_excluded_from_diagnostic_copy() {
        let safe = safe_diagnostic(
            "operation failed\npassword=do-not-copy\n-----BEGIN PRIVATE KEY-----\nkey-data\n-----END PRIVATE KEY-----\nWin32 error 5",
        );
        assert!(safe.contains("operation failed"));
        assert!(safe.contains("Win32 error 5"));
        assert!(!safe.contains("do-not-copy"));
        assert!(!safe.contains("key-data"));
    }
}
