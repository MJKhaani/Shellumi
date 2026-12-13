//! Device-local terminal tools. Only the selected pane supplies history and actions.
use crate::{
    terminal_resources::HostHistoryResult,
    theme::{rgb, MacTheme},
    SessionKind, SessionTab, Shellumi, TerminalPane, MONOSPACE_FONT,
};
use gpui::{div, prelude::*, px, Context, Div, ElementId, FontWeight, SharedString, Stateful};
use shellumi_storage::desktop::{TerminalFont, TerminalTheme};
use shellumi_ui::components::{
    action_icon::ActionIcon,
    button::{AppButton, ButtonSize, ButtonVariant},
};

use super::icon::{Icon, IconName};

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub(crate) enum TerminalTool {
    #[default]
    Commands,
    Snippets,
    History,
    Visual,
}

impl TerminalTool {
    const ALL: [(Self, &'static str, IconName); 4] = [
        (Self::Commands, "Commands", IconName::Terminal),
        (Self::Snippets, "Snippets", IconName::Snippets),
        (Self::History, "History", IconName::History),
        (Self::Visual, "Visual", IconName::Settings),
    ];
}

pub(crate) fn command_button(
    id: impl Into<ElementId>,
    icon: impl gpui::IntoElement,
    label: impl Into<SharedString>,
    variant: ButtonVariant,
    selected: bool,
) -> Stateful<Div> {
    AppButton::control(id, variant, ButtonSize::Sm, selected)
        .w_full()
        .justify_start()
        .child(icon)
        .child(div().min_w_0().truncate().child(label.into()))
}

fn label(value: impl Into<SharedString>) -> Div {
    div()
        .min_w_0()
        .truncate()
        .text_sm()
        .font_weight(FontWeight::SEMIBOLD)
        .child(value.into())
}

fn section_title(value: &'static str) -> Div {
    div()
        .w_full()
        .flex_shrink_0()
        .text_sm()
        .font_weight(FontWeight::SEMIBOLD)
        .child(value)
}

fn theme_preview(palette: crate::terminal_theme::Palette) -> Div {
    let chip = |color: u32, width: f32| {
        div()
            .w(px(width))
            .h(px(3.0))
            .rounded_sm()
            .bg(gpui::rgb(color))
    };
    div()
        .w(px(66.0))
        .h(px(34.0))
        .flex_shrink_0()
        .rounded_md()
        .border_1()
        .border_color(gpui::Hsla::from(gpui::rgb(palette.foreground)).opacity(0.32))
        .bg(gpui::rgb(palette.background))
        .px_1p5()
        .flex()
        .flex_col()
        .justify_center()
        .gap_1()
        .child(div().flex().gap_1().child(chip(palette.foreground, 38.0)))
        .child(
            div()
                .flex()
                .gap_1()
                .child(chip(palette.ansi[2], 24.0))
                .child(chip(palette.ansi[4], 20.0)),
        )
        .child(
            div()
                .flex()
                .gap_1()
                .child(chip(palette.ansi[6], 14.0))
                .child(chip(palette.ansi[3], 24.0))
                .child(
                    div()
                        .w(px(3.0))
                        .h(px(6.0))
                        .rounded_sm()
                        .bg(gpui::rgb(palette.cursor)),
                ),
        )
}

fn hint(value: &'static str) -> Div {
    div()
        .text_xs()
        .text_color(rgb(MacTheme::TEXT_SECONDARY))
        .child(value)
}

impl Shellumi {
    fn active_terminal_tools_tab(&self) -> Option<u64> {
        if self.page.is_some() {
            return None;
        }
        let tab = self.active_tab_idx.and_then(|index| self.tabs.get(index))?;
        (!tab.panes.is_empty()
            && !matches!(tab.kind, SessionKind::RemoteDesktop | SessionKind::Sftp))
        .then_some(tab.id)
    }

    pub(crate) fn active_terminal_tools_available(&self) -> bool {
        self.active_terminal_tools_tab().is_some()
    }

    pub(crate) fn terminal_tools_are_open(&self) -> bool {
        self.terminal_tools_tab.is_some()
            && self.terminal_tools_tab == self.active_terminal_tools_tab()
    }

    pub(crate) fn dismiss_terminal_tools(&mut self) {
        self.terminal_tools_tab = None;
        self.prune_host_history();
    }

    pub(crate) fn dismiss_inactive_terminal_tools(&mut self) {
        if self.terminal_tools_tab.is_some() && !self.terminal_tools_are_open() {
            self.dismiss_terminal_tools();
        }
    }

    pub(crate) fn open_terminal_tool(&mut self, tool: TerminalTool, cx: &mut Context<Self>) {
        if let Some(tab_id) = self.active_terminal_tools_tab() {
            self.terminal_tools_tab = Some(tab_id);
            self.terminal_tool = tool;
            cx.notify();
        }
    }

    pub(crate) fn toggle_terminal_tools(
        &mut self,
        window: &mut gpui::Window,
        cx: &mut Context<Self>,
    ) {
        if self.terminal_tools_are_open() {
            self.close_terminal_tools(window, cx);
        } else if self.active_terminal_tools_available() {
            self.open_terminal_tool(self.terminal_tool, cx);
            window.focus(&self.side_panel_focus);
        }
    }

    fn close_terminal_tools(&mut self, window: &mut gpui::Window, cx: &mut Context<Self>) {
        self.dismiss_terminal_tools();
        if let Some(pane) = self
            .active_tab_idx
            .and_then(|i| self.tabs.get(i))
            .and_then(|tab| tab.panes.get(tab.active_pane_idx))
        {
            window.focus(&pane.focus_handle);
        }
        cx.notify();
    }

    pub(crate) fn toggle_terminal_snippets(&mut self, cx: &mut Context<Self>) {
        if self.terminal_tools_are_open() && self.terminal_tool == TerminalTool::Snippets {
            self.dismiss_terminal_tools();
            cx.notify();
        } else {
            self.open_terminal_tool(TerminalTool::Snippets, cx);
        }
    }

    pub(crate) fn render_terminal_tools(
        &self,
        tab: &SessionTab,
        commands: Option<Div>,
        viewport_width: f32,
        cx: &mut Context<Self>,
    ) -> Option<Stateful<Div>> {
        if !self.terminal_tools_are_open() {
            return None;
        }
        let pane = tab.panes.get(tab.active_pane_idx)?;
        let mut tabs = div()
            .flex()
            .min_w_0()
            .gap_1()
            .items_center()
            .flex_shrink_0();
        for (i, (tool, title, icon)) in TerminalTool::ALL.into_iter().enumerate() {
            tabs = tabs.child(
                AppButton::compact_toolbar(
                    ("terminal-tool-tab", i),
                    Icon::new(icon).size(14.0),
                    title,
                    ButtonVariant::Ghost,
                    self.terminal_tool == tool,
                )
                .on_click(cx.listener(move |app, _, _, cx| {
                    app.terminal_tool = tool;
                    cx.notify();
                })),
            );
        }
        let snippets_unavailable = pane.vault_id != self.active_vault_id
            || !self.active_vault_keys.contains_key(&self.active_vault_id);
        let (title, content, centered) = match self.terminal_tool {
            TerminalTool::Commands => ("Commands", commands.unwrap_or_else(div), false),
            TerminalTool::Snippets if snippets_unavailable => (
                "Snippets",
                tools_empty(
                    IconName::Keychain,
                    "Vault locked",
                    "Unlock this session’s vault to see its snippets.",
                ),
                true,
            ),
            TerminalTool::Snippets if self.snippets.is_empty() => (
                "Snippets",
                tools_empty(
                    IconName::Snippets,
                    "No saved snippets",
                    "Snippets you create in the Snippets view appear here.",
                ),
                true,
            ),
            TerminalTool::Snippets => ("Snippets", self.terminal_snippets(pane, cx), false),
            TerminalTool::History => ("History", self.terminal_history(pane, cx), false),
            TerminalTool::Visual => ("Visual", self.terminal_visual_tools(cx), false),
        };
        let body = if centered {
            div().flex_1().min_h_0().overflow_hidden().child(content)
        } else {
            div().flex().flex_col().flex_1().min_h_0().child(
                shellumi_ui::components::side_panel::scroll_body(
                    ("terminal-tool-content", self.terminal_tool as usize),
                    content,
                ),
            )
        };
        Some(
            shellumi_ui::components::side_panel::overlay("terminal-tools-panel", viewport_width)
                .track_focus(&self.side_panel_focus)
                .key_context("TerminalTools")
                .on_any_mouse_down(cx.listener(|app, _, window, cx| {
                    if !app.side_panel_focus.contains_focused(window, cx) {
                        window.focus(&app.side_panel_focus);
                    }
                    cx.stop_propagation();
                }))
                .on_key_down(cx.listener(|app, event: &gpui::KeyDownEvent, window, cx| {
                    if event.keystroke.key == "escape" {
                        app.close_terminal_tools(window, cx);
                        cx.stop_propagation();
                    }
                }))
                .child(
                    tabs.child(div().flex_1()).child(
                        shellumi_ui::components::side_panel::close_button(
                            "close-terminal-tools",
                            "Hide terminal tools",
                        )
                        .on_click(cx.listener(|app, _, window, cx| {
                            app.close_terminal_tools(window, cx);
                        })),
                    ),
                )
                .child(section_title(title))
                .child(body),
        )
    }

    fn terminal_snippet_target_is_current(&self, pane_id: u64) -> bool {
        self.active_terminal_tools_available()
            && self
                .active_tab_idx
                .and_then(|i| self.tabs.get(i))
                .and_then(|tab| tab.panes.get(tab.active_pane_idx))
                .is_some_and(|pane| pane.id == pane_id && pane.vault_id == self.active_vault_id)
            && self.active_vault_keys.contains_key(&self.active_vault_id)
    }

    fn terminal_snippets(&self, pane: &TerminalPane, cx: &mut Context<Self>) -> Div {
        let can_run = pane.session.is_some()
            && !pane.protects_interactive_input()
            && !matches!(pane.kind, SessionKind::Telnet);
        let pane_id = pane.id;
        let mut list = div().flex().flex_col().gap_2();
        for snippet in &self.snippets {
            let id = snippet.id;
            let mut row = div()
                .flex()
                .items_center()
                .gap_1()
                .child(div().flex_1().min_w_0().child(label(snippet.name.clone())));
            row = row.child(
                AppButton::compact_toolbar(
                    ("terminal-snippet-copy", id as usize),
                    ActionIcon::Paste.render(),
                    "Copy snippet text",
                    ButtonVariant::Ghost,
                    false,
                )
                .on_click(cx.listener(move |app, _, _, cx| {
                    if app.terminal_snippet_target_is_current(pane_id) {
                        if let Some(snippet) = app.snippets.iter().find(|snippet| snippet.id == id)
                        {
                            cx.write_to_clipboard(gpui::ClipboardItem::new_string(
                                snippet.command.clone(),
                            ));
                        }
                    }
                })),
            );
            if can_run {
                row = row.child(
                    AppButton::compact_toolbar(
                        ("terminal-snippet-run", id as usize),
                        ActionIcon::Play.render(),
                        "Run in the selected pane",
                        ButtonVariant::Ghost,
                        false,
                    )
                    .on_click(cx.listener(move |app, _, _, cx| {
                        if app.terminal_snippet_target_is_current(pane_id) {
                            app.insert_snippet(id, true, cx);
                        }
                    })),
                );
            }
            list = list.child(row);
        }
        list
    }

    fn terminal_visual_tools(&self, cx: &mut Context<Self>) -> Div {
        let prefs = &self.desktop.preferences;
        let mut panel = div()
            .flex()
            .flex_col()
            .gap_1()
            .child(hint("Applies to terminals on this device."))
            .child(section_title("Font"));
        for (i, font) in TerminalFont::ALL.into_iter().enumerate() {
            if crate::terminal_fonts::available(font) {
                panel = panel.child(
                    AppButton::control(
                        ("terminal-tool-font", i),
                        ButtonVariant::Ghost,
                        ButtonSize::Sm,
                        prefs.terminal_font == font,
                    )
                    .w_full()
                    .justify_start()
                    .child(div().truncate().child(font.label()))
                    .on_click(cx.listener(move |app, _, _, cx| app.set_terminal_font(font, cx))),
                );
            }
        }
        panel = panel
            .child(self.terminal_visual_stepper(
                "font",
                format!("Font size · {} px", prefs.terminal_font_size),
                1,
                cx,
            ))
            .child(section_title("Terminal theme"));
        for (i, theme) in TerminalTheme::ALL.into_iter().enumerate() {
            let palette = crate::terminal_theme::Palette::from(theme);
            panel = panel.child(
                AppButton::control(
                    ("terminal-tool-theme", i),
                    ButtonVariant::Ghost,
                    ButtonSize::Sm,
                    prefs.terminal_theme == theme,
                )
                .w_full()
                .h(px(46.0))
                .gap_2()
                .tab_index(0)
                .justify_start()
                .child(theme_preview(palette))
                .child(div().flex_1().min_w_0().text_sm().child(theme.label()))
                .children((prefs.terminal_theme == theme).then(|| {
                    div()
                        .flex_shrink_0()
                        .text_color(rgb(MacTheme::ACCENT_BLUE))
                        .child("✓")
                }))
                .on_click(cx.listener(move |app, _, _, cx| app.set_terminal_theme(theme, cx))),
            );
        }
        panel
            .child(section_title("Monitoring"))
            .child(self.terminal_visual_stepper(
                "monitor_terminal_opacity",
                format!(
                    "Idle opacity · {}%",
                    prefs.terminal_resources_opacity_percent
                ),
                5,
                cx,
            ))
            .child(hint("Hover over graphs to see them at full opacity."))
    }

    fn terminal_visual_stepper(
        &self,
        key: &'static str,
        text: String,
        step: i32,
        cx: &mut Context<Self>,
    ) -> Div {
        let step_button = |id, symbol, delta| {
            AppButton::sized((key, id), symbol, ButtonVariant::Secondary, ButtonSize::Sm)
                .on_click(cx.listener(move |app, _, _, cx| app.change_preference(key, delta, cx)))
        };
        div()
            .flex()
            .items_center()
            .gap_2()
            .child(step_button(0_usize, "−", -step))
            .child(div().flex_1().min_w_0().truncate().text_xs().child(text))
            .child(step_button(1_usize, "+", step))
    }
}

fn tools_empty(icon: IconName, title: &'static str, detail: &'static str) -> Div {
    shellumi_ui::components::empty_state::empty_state(Icon::new(icon).size(26.0), title, detail)
}

impl Shellumi {
    fn terminal_history(&self, pane: &TerminalPane, cx: &mut Context<Self>) -> Div {
        let mut list = div().flex().flex_col().gap_2();
        if pane.vault_id != self.active_vault_id
            || !self.active_vault_keys.contains_key(&self.active_vault_id)
        {
            return list.child(hint("Unlock this session’s vault to view history."));
        }
        let pane_id = pane.id;
        let result = self.host_history_result(pane_id);
        if self.can_read_host_history(pane_id) {
            list = list.child(hint(
                "Saved commands may contain secrets. Shellumi shows them here without saving or syncing them.",
            ));
            if matches!(result, Some(HostHistoryResult::Loading)) {
                list = list.child(hint("Reading saved history…"));
            } else {
                list = list.child(
                    command_button(
                        "terminal-read-host-history",
                        Icon::new(IconName::History).size(14.0),
                        if result.is_some() {
                            "Reload host history"
                        } else {
                            "Load host history"
                        },
                        ButtonVariant::Ghost,
                        false,
                    )
                    .on_click(cx.listener(move |app, _, _, cx| app.read_host_history(pane_id, cx))),
                );
            }
        }
        match result {
            Some(HostHistoryResult::Entries(entries)) if !entries.is_empty() => {
                return list
                    .child(hint("Saved on the host · newest first"))
                    .children(entries.iter().map(|line| history_row(line.clone())));
            }
            Some(HostHistoryResult::Entries(_)) => {
                list = list.child(hint("The host’s saved history is empty."));
            }
            Some(HostHistoryResult::Notice(message)) => list = list.child(hint(message)),
            _ => {}
        }
        let commands = pane.terminal.command_history();
        if commands.is_empty() {
            if result.is_none() && !self.can_read_host_history(pane_id) {
                return list.child(tools_empty(
                    IconName::History,
                    "No command history",
                    "Saved host history requires a supported SSH session. This pane has not reported any commands.",
                ));
            }
        } else {
            list = list.child(hint("Reported in this session · newest first"));
            for command in commands.iter().rev().take(100) {
                let preview: String = command
                    .chars()
                    .filter(|ch| !ch.is_control())
                    .take(512)
                    .collect();
                list = list.child(history_row(preview));
            }
        }
        list
    }
}

fn history_row(command: String) -> Div {
    div()
        .min_w_0()
        .px_2()
        .py_1()
        .rounded_sm()
        .bg(rgb(MacTheme::INPUT_BG))
        .font_family(MONOSPACE_FONT)
        .text_xs()
        .child(command)
}
