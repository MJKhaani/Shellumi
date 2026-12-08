//! Device-local setup appearance draft and semantic theme previews.
use super::{SetupWizardView, WizardPage};
use crate::app_appearance::{load_device_preferences, SetupAppearanceChanges};
use crate::terminal_theme::Palette;
use gpui::{div, prelude::*, px, Context, Div, FontWeight};
use shellumi_storage::desktop::{TerminalFont, TerminalTheme};
use shellumi_ui::{
    components::{
        button::{AppButton, ButtonSize, ButtonVariant},
        form::checkbox_control,
        notice::{notice_card, NoticeKind},
    },
    theme::{rgb, AppScheme, ShellumiTheme as Theme},
};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) struct Choices {
    scheme: AppScheme,
    terminal: TerminalTheme,
    legacy_ssh: bool,
    terminal_resources: bool,
    host_reachability: bool,
    host_logo_detection: bool,
}

impl Choices {
    fn changes_from(self, initial: Self) -> SetupAppearanceChanges {
        SetupAppearanceChanges {
            scheme: (self.scheme != initial.scheme).then_some(self.scheme),
            terminal: (self.terminal != initial.terminal).then_some(self.terminal),
            legacy_ssh: (self.legacy_ssh != initial.legacy_ssh).then_some(self.legacy_ssh),
            terminal_resources: (self.terminal_resources != initial.terminal_resources)
                .then_some(self.terminal_resources),
            host_reachability: (self.host_reachability != initial.host_reachability)
                .then_some(self.host_reachability),
            host_logo_detection: (self.host_logo_detection != initial.host_logo_detection)
                .then_some(self.host_logo_detection),
        }
    }
}

#[derive(Clone, Copy, Default)]
pub(super) enum AppearanceState {
    #[default]
    Unloaded,
    Loading,
    Unavailable,
    Ready {
        initial: Choices,
        draft: Choices,
    },
}

impl SetupWizardView {
    pub(super) fn open_appearance_step(&mut self, cx: &mut Context<Self>) {
        if !self.controller.navigate_to(WizardPage::Appearance) {
            return;
        }
        if !matches!(
            self.appearance,
            AppearanceState::Loading | AppearanceState::Ready { .. }
        ) {
            self.load_appearance(cx);
        }
        cx.notify();
    }

    fn load_appearance(&mut self, cx: &mut Context<Self>) {
        self.appearance = AppearanceState::Loading;
        let database = self.device_preferences_db.clone();
        let scheme = self.initial_app_scheme;
        let task = cx.background_executor().spawn(async move {
            let path = database
                .to_str()
                .ok_or("Invalid device preferences path.")?;
            load_device_preferences(path)
        });
        cx.spawn(async move |view, cx| {
            let result = task.await;
            let _ = view.update(cx, |view, cx| {
                view.appearance = match result {
                    Ok(prefs) => {
                        let choices = Choices {
                            scheme,
                            terminal: prefs.terminal_theme,
                            legacy_ssh: prefs.allow_legacy_ssh_algorithms,
                            terminal_resources: prefs.terminal_resources_enabled,
                            host_reachability: prefs.host_reachability_enabled,
                            host_logo_detection: prefs.host_logo_detection_enabled,
                        };
                        AppearanceState::Ready { initial: choices, draft: choices }
                    }
                    Err(error) => {
                        tracing::warn!(%error, "Could not load device preferences for setup appearance");
                        AppearanceState::Unavailable
                    }
                };
                cx.notify();
            });
        }).detach();
        cx.notify();
    }

    pub(super) fn wizard_preview_scheme(&self) -> AppScheme {
        match self.appearance {
            AppearanceState::Ready { draft, .. } => draft.scheme,
            _ => self.initial_app_scheme,
        }
    }

    fn preview_wizard_scheme(&mut self, scheme: AppScheme, cx: &mut Context<Self>) {
        if let AppearanceState::Ready { draft, .. } = &mut self.appearance {
            if draft.scheme != scheme {
                self.previous_theme_preview = Some(draft.scheme);
                draft.scheme = scheme;
                self.theme_preview_revision = self.theme_preview_revision.wrapping_add(1);
                tracing::debug!(theme = scheme.id(), "Previewing wizard appearance");
                cx.refresh_windows();
                cx.notify();
            }
        }
    }

    pub(crate) fn setup_appearance_changes(&self) -> SetupAppearanceChanges {
        let mut changes = match self.appearance {
            AppearanceState::Ready { initial, draft } => draft.changes_from(initial),
            _ => SetupAppearanceChanges::default(),
        };
        // A fresh setup that keeps the initial look also follows the OS later.
        // Existing installs only persist explicit edits.
        if self.first_run_system && changes.scheme.is_none() {
            changes.scheme = Some(AppScheme::System);
        }
        changes
    }

    pub(super) fn skip_appearance(&mut self, cx: &mut Context<Self>) {
        let original_scheme = self.wizard_preview_scheme();
        if let AppearanceState::Ready { initial, draft } = &mut self.appearance {
            draft.scheme = initial.scheme;
            draft.terminal = initial.terminal;
        }
        if self.wizard_preview_scheme() != original_scheme {
            self.previous_theme_preview = Some(original_scheme);
            self.theme_preview_revision = self.theme_preview_revision.wrapping_add(1);
            cx.refresh_windows();
        }
        self.open_connection_options(cx);
    }

    pub(super) fn open_connection_options(&mut self, cx: &mut Context<Self>) {
        if self.controller.navigate_to(WizardPage::ConnectionOptions) {
            cx.notify();
        }
    }

    pub(super) fn reset_connection_options(&mut self) {
        if let AppearanceState::Ready { initial, draft } = &mut self.appearance {
            draft.legacy_ssh = initial.legacy_ssh;
            draft.terminal_resources = initial.terminal_resources;
            draft.host_reachability = initial.host_reachability;
            draft.host_logo_detection = initial.host_logo_detection;
        }
    }

    pub(super) fn appearance_loading(&self) -> bool {
        matches!(self.appearance, AppearanceState::Loading)
    }

    pub(super) fn appearance_summary(&self) -> String {
        match self.appearance {
            AppearanceState::Ready { draft, .. } => format!(
                "{} · {} · Legacy SSH {} · Resource graphs {} · ICMP {} · Auto logos {}",
                draft.scheme.label(),
                draft.terminal.label(),
                if draft.legacy_ssh { "on" } else { "off" },
                if draft.terminal_resources {
                    "on"
                } else {
                    "off"
                },
                if draft.host_reachability { "on" } else { "off" },
                if draft.host_logo_detection {
                    "on"
                } else {
                    "off"
                }
            ),
            _ => "Keep current appearance and connection defaults".into(),
        }
    }

    fn monitoring_toggle(
        &self,
        control: usize,
        id: &'static str,
        checked: bool,
        label: &'static str,
        field: fn(&mut Choices) -> &mut bool,
        cx: &mut Context<Self>,
    ) -> gpui::Stateful<Div> {
        checkbox_control(id, checked, label)
            .track_focus(&self.monitoring_focus[control])
            .focus(|style| style.bg(rgb(Theme::SURFACE_ACTIVE)))
            .on_click(cx.listener(move |view, _, _, cx| view.change_monitoring_choice(field, cx)))
            .on_key_down(cx.listener(move |view, event: &gpui::KeyDownEvent, _, cx| {
                if matches!(event.keystroke.key.as_str(), "space" | "enter") && !event.is_held {
                    cx.stop_propagation();
                    view.change_monitoring_choice(field, cx);
                }
            }))
    }

    fn change_monitoring_choice(
        &mut self,
        field: fn(&mut Choices) -> &mut bool,
        cx: &mut Context<Self>,
    ) {
        if let AppearanceState::Ready { draft, .. } = &mut self.appearance {
            let value = field(draft);
            *value = !*value;
            cx.notify();
        }
    }

    fn choose_terminal_theme(&mut self, terminal: TerminalTheme, cx: &mut Context<Self>) {
        if let AppearanceState::Ready { draft, .. } = &mut self.appearance {
            draft.terminal = terminal;
            cx.notify();
        }
    }

    pub(super) fn render_appearance_step(&self, cx: &mut Context<Self>) -> Div {
        let mut page = div().w_full().min_w_0().flex().flex_col().gap_4()
            .child(div().text_2xl().font_weight(FontWeight::SEMIBOLD)
                .text_color(rgb(Theme::TEXT_PRIMARY)).child("Appearance"))
            .child(div().text_sm().text_color(rgb(Theme::TEXT_SECONDARY))
                .child("Preview your choices here. They’re saved on this device when you launch Shellumi."));
        let draft = match self.appearance {
            AppearanceState::Ready { draft, .. } => draft,
            AppearanceState::Unavailable => {
                return page
                    .child(notice_card(NoticeKind::Warning, None,
                        "Device preferences couldn’t be read. You can retry or continue without changing them."))
                    .child(AppButton::new("wizard-appearance-retry", "Retry", ButtonVariant::Secondary)
                        .on_click(cx.listener(|view, _, _, cx| view.load_appearance(cx))));
            }
            AppearanceState::Unloaded | AppearanceState::Loading => {
                return page.child(notice_card(
                    NoticeKind::Info,
                    None,
                    "Loading device preferences…",
                ));
            }
        };

        let mut schemes = div()
            .w_full()
            .flex()
            .flex_col()
            .gap_2()
            .child(section_label("Application theme"));
        for row in AppScheme::ALL.chunks(2) {
            let mut cards = div().w_full().min_w_0().flex().gap_2();
            for scheme in row.iter().copied() {
                cards = cards.child(
                    AppButton::control(
                        ("wizard-app-theme", scheme as usize),
                        ButtonVariant::Secondary,
                        ButtonSize::Lg,
                        scheme == draft.scheme,
                    )
                    .h(px(58.0))
                    .flex_1()
                    .min_w_0()
                    .justify_start()
                    .child(theme_preview(scheme))
                    .child(
                        div()
                            .flex_1()
                            .min_w_0()
                            .text_xs()
                            .truncate()
                            .child(scheme.label()),
                    )
                    .when(scheme == draft.scheme, |card| {
                        card.child(div().flex_shrink_0().text_xs().child("✓"))
                    })
                    .on_click(cx.listener(move |view, _, _, cx| {
                        view.preview_wizard_scheme(scheme, cx);
                    })),
                );
            }
            schemes = schemes.child(cards);
        }
        page = page.child(schemes);

        let mut terminals = div().w_full().min_w_0().flex().flex_wrap().gap_2();
        for (i, terminal) in TerminalTheme::ALL.into_iter().enumerate() {
            let selected = terminal == draft.terminal;
            let option = AppButton::control(
                ("wizard-terminal-theme", i),
                ButtonVariant::Secondary,
                ButtonSize::Sm,
                selected,
            )
            .relative()
            .track_focus(&self.terminal_theme_focus[i])
            .child(terminal.label())
            // Keep the checkmark's space in every state so selecting a
            // terminal theme never rearranges the wrapped buttons.
            .child(
                div()
                    .w(px(12.0))
                    .flex_shrink_0()
                    .text_center()
                    .opacity(if selected { 1.0 } else { 0.0 })
                    .child("✓"),
            )
            .on_click(cx.listener(move |view, _, _, cx| view.choose_terminal_theme(terminal, cx)))
            .on_key_down(cx.listener(
                move |view, event: &gpui::KeyDownEvent, _, cx| {
                    if matches!(event.keystroke.key.as_str(), "space" | "enter") && !event.is_held {
                        view.choose_terminal_theme(terminal, cx);
                        cx.stop_propagation();
                    }
                },
            ));
            #[cfg(feature = "monitoring-acceptance")]
            let option = {
                let bounds = self.terminal_choice_bounds.clone();
                option.child(
                    gpui::canvas(
                        move |rect, _, _| bounds.borrow_mut()[i] = Some(rect),
                        |_, (), _, _| {},
                    )
                    .absolute()
                    .inset_0(),
                )
            };
            terminals = terminals.child(option);
        }
        page.child(
            div()
                .w_full()
                .min_w_0()
                .flex()
                .flex_col()
                .gap_2()
                .child(section_label("Terminal style"))
                .child(terminals)
                .child(terminal_preview(draft.terminal)),
        )
    }

    pub(super) fn render_connection_options(&self, cx: &mut Context<Self>) -> Div {
        let page = div()
            .w_full()
            .min_w_0()
            .flex()
            .flex_col()
            .gap_4()
            .child(
                div()
                    .text_2xl()
                    .font_weight(FontWeight::SEMIBOLD)
                    .text_color(rgb(Theme::TEXT_PRIMARY))
                    .child("Connection Options"),
            )
            .child(
                div()
                    .text_sm()
                    .text_color(rgb(Theme::TEXT_SECONDARY))
                    .child(
                        "These options are optional. Keep your current settings to skip this step.",
                    ),
            );
        let AppearanceState::Ready { draft, .. } = self.appearance else {
            return page;
        };
        page
        .child(
            div().w_full().min_w_0().flex().flex_col().gap_2().p_3().rounded_md()
                .bg(rgb(Theme::INPUT_BG)).border_1().border_color(rgb(Theme::SEPARATOR))
                .child(self.monitoring_toggle(3, "wizard-legacy-ssh", draft.legacy_ssh,
                    "Enable legacy SSH compatibility", |draft| &mut draft.legacy_ssh, cx))
                .child(div().text_xs().text_color(rgb(Theme::TEXT_SECONDARY)).child(
                    "Only for trusted older equipment. This allows supported legacy SSHv2 algorithms; it does not enable SSHv1 or bypass host-key checks.",
                ))
        )
        .child(
            div().w_full().min_w_0().flex().flex_col().gap_3()
                .child(section_label("Optional monitoring"))
                .child(div().text_xs().text_color(rgb(Theme::TEXT_SECONDARY))
                    .child("Examples only. Setup never contacts a host. Change these choices and intervals later in Settings → Monitoring."))
                .child(
                    div().w_full().min_w_0().flex().flex_col().gap_2().p_3().rounded_md()
                        .bg(rgb(Theme::INPUT_BG)).border_1().border_color(rgb(Theme::SEPARATOR))
                        .child(self.monitoring_toggle(0, "wizard-terminal-resources", draft.terminal_resources,
                            "Terminal resources (Experimental)", |draft| &mut draft.terminal_resources, cx))
                        .child(div().text_xs().text_color(rgb(Theme::TEXT_SECONDARY))
                            .child("Compact CPU, memory, and network line graphs on supported Linux and macOS SSH hosts. Cisco IOS and IOS XE monitoring is paused."))
                        .child(crate::terminal_resources::terminal_resources_preview()),
                )
                .child(
                    div().w_full().min_w_0().flex().flex_col().gap_2().p_3().rounded_md()
                        .bg(rgb(Theme::INPUT_BG)).border_1().border_color(rgb(Theme::SEPARATOR))
                        .child(self.monitoring_toggle(1, "wizard-host-reachability", draft.host_reachability,
                            "Check host reachability (ICMP)", |draft| &mut draft.host_reachability, cx))
                        .child(div().text_xs().text_color(rgb(Theme::TEXT_SECONDARY))
                            .child("Show the latest ping result around each host logo. A reply shows a repeating double heartbeat; no reply does not mean offline."))
                        .child(crate::host_reachability::host_reachability_preview(self.interface_animations)),
                )
                .child(
                    div().w_full().min_w_0().flex().flex_col().gap_2().p_3().rounded_md()
                        .bg(rgb(Theme::INPUT_BG)).border_1().border_color(rgb(Theme::SEPARATOR))
                        .child(self.monitoring_toggle(2, "wizard-auto-host-logo", draft.host_logo_detection,
                            "Detect host logos automatically", |draft| &mut draft.host_logo_detection, cx))
                        .child(div().text_xs().text_color(rgb(Theme::TEXT_SECONDARY))
                            .child("Identify supported systems after you open a saved SSH terminal. A logo selected in the Host inspector overrides detection."))
                        .child(example_host_logos()),
                )
        )
    }
}

fn example_host_logos() -> Div {
    let mut row = div()
        .flex()
        .flex_wrap()
        .gap_3()
        .text_xs()
        .text_color(rgb(Theme::TEXT_SECONDARY));
    for (icon, name) in [
        ("os_ubuntu", "Ubuntu"),
        ("os_freebsd", "FreeBSD"),
        ("server", "Unknown"),
    ] {
        row = row.child(
            div()
                .flex()
                .items_center()
                .gap_1()
                .child(crate::ui::icon::render_icon(icon, false, 22.0))
                .child(name),
        );
    }
    row
}

fn section_label(label: &'static str) -> Div {
    div()
        .text_sm()
        .font_weight(FontWeight::SEMIBOLD)
        .text_color(rgb(Theme::TEXT_PRIMARY))
        .child(label)
}

fn theme_preview(scheme: AppScheme) -> Div {
    let mut pane = div()
        .w(px(38.0))
        .h(px(27.0))
        .flex_shrink_0()
        .flex()
        .rounded_sm()
        .overflow_hidden()
        .border_1()
        .border_color(scheme.preview_color(Theme::SEPARATOR))
        .bg(scheme.preview_color(Theme::CONTENT_BG));
    pane = pane.child(
        div()
            .w(px(10.0))
            .h_full()
            .bg(scheme.preview_color(Theme::SIDEBAR_BG)),
    );
    pane.child(
        div()
            .flex_1()
            .flex()
            .flex_col()
            .gap_1()
            .p_1()
            .child(
                div()
                    .w_full()
                    .h(px(3.0))
                    .rounded_sm()
                    .bg(scheme.preview_color(Theme::ACCENT_BLUE)),
            )
            .child(
                div()
                    .w(px(13.0))
                    .h(px(2.0))
                    .rounded_sm()
                    .bg(scheme.preview_color(Theme::TEXT_SECONDARY)),
            ),
    )
}

fn terminal_preview(terminal: TerminalTheme) -> Div {
    let palette = Palette::from(terminal);
    let mut colors = div().flex().items_center().gap_1p5();
    for color in &palette.ansi[1..=6] {
        colors = colors.child(
            div()
                .w(px(10.0))
                .h(px(5.0))
                .rounded_sm()
                .bg(gpui::rgb(*color)),
        );
    }
    div()
        .w_full()
        .min_w_0()
        .rounded_md()
        .p_3()
        .flex()
        .flex_col()
        .gap_2()
        .bg(gpui::rgb(palette.background))
        .text_color(gpui::rgb(palette.foreground))
        .font_family(crate::terminal_fonts::effective(TerminalFont::default()))
        .text_xs()
        .child(colors)
        .child(
            div()
                .flex()
                .items_center()
                .gap_1()
                .child("ops@switch  $ show status")
                .child(div().w(px(7.0)).h(px(12.0)).bg(gpui::rgb(palette.cursor))),
        )
        .child("Link status    Up")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_modified_wizard_fields_become_device_changes() {
        let initial = Choices {
            scheme: AppScheme::System,
            terminal: TerminalTheme::Shellumi,
            legacy_ssh: false,
            terminal_resources: false,
            host_reachability: false,
            host_logo_detection: false,
        };
        assert_eq!(
            initial.changes_from(initial),
            SetupAppearanceChanges::default()
        );
        let draft = Choices {
            terminal: TerminalTheme::Nord,
            ..initial
        };
        assert_eq!(
            draft.changes_from(initial).terminal,
            Some(TerminalTheme::Nord)
        );
        assert_eq!(draft.changes_from(initial).scheme, None);
        assert_eq!(draft.changes_from(initial).legacy_ssh, None);
        let enabled = Choices {
            terminal_resources: true,
            host_reachability: true,
            ..draft
        };
        assert_eq!(enabled.changes_from(initial).terminal_resources, Some(true));
        assert_eq!(enabled.changes_from(initial).host_reachability, Some(true));
        assert_eq!(draft.changes_from(initial).host_reachability, None);
        assert_eq!(
            Choices {
                host_logo_detection: true,
                ..initial
            }
            .changes_from(initial)
            .host_logo_detection,
            Some(true)
        );
        assert_eq!(
            Choices {
                legacy_ssh: true,
                ..draft
            }
            .changes_from(initial)
            .legacy_ssh,
            Some(true)
        );
    }
}

#[cfg(feature = "monitoring-acceptance")]
#[path = "setup_wizard_monitoring_acceptance.rs"]
pub mod acceptance;
