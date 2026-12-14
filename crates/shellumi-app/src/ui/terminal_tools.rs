//! Device-local terminal tools. Only the selected pane supplies history and actions.
use crate::{
    terminal_resources::HostHistoryResult,
    theme::{rgb, MacTheme},
    SessionKind, SessionTab, Shellumi, TerminalPane, MONOSPACE_FONT,
};
use gpui::{div, prelude::*, px, Context, Div, ElementId, FontWeight, SharedString, Stateful};
use shellumi_core::snippet::{
    snippet_package_name, SnippetPlatform, SnippetShell, SnippetTerminalContext,
};
use shellumi_storage::desktop::{TerminalFont, TerminalTheme};
use shellumi_terminal::shell_integration::ReportedShell;
use shellumi_ui::components::{
    action_icon::ActionIcon,
    button::{AppButton, ButtonSize, ButtonVariant},
};

use super::icon::{Icon, IconName};

#[derive(Default)]
pub(crate) struct PaneSnippetContext {
    launched_shell: Option<SnippetShell>,
    platform: Option<SnippetPlatform>,
    shell: Option<SnippetShell>,
    show_all: bool,
    picker: Option<TargetPicker>,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum TargetPicker {
    Platform,
    Shell,
}

const PLATFORMS: [(SnippetPlatform, &str); 6] = [
    (SnippetPlatform::Linux, "Linux"),
    (SnippetPlatform::MacOs, "macOS"),
    (SnippetPlatform::Windows, "Windows"),
    (SnippetPlatform::CiscoIos, "Cisco IOS"),
    (SnippetPlatform::CiscoIosXe, "Cisco IOS XE"),
    (SnippetPlatform::CiscoNxOs, "Cisco NX-OS"),
];

const SHELLS: [(SnippetShell, &str); 6] = [
    (SnippetShell::Bash, "Bash"),
    (SnippetShell::Zsh, "Zsh"),
    (SnippetShell::Fish, "Fish"),
    (SnippetShell::PowerShell, "PowerShell"),
    (SnippetShell::Cmd, "Command Prompt"),
    (SnippetShell::CiscoCli, "Cisco CLI"),
];

impl PaneSnippetContext {
    pub(crate) fn for_launch(kind: SessionKind, program: Option<&str>) -> Self {
        Self {
            launched_shell: (kind == SessionKind::Local)
                .then(|| shell_for_program(program?))
                .flatten(),
            ..Default::default()
        }
    }
}

fn shell_for_program(program: &str) -> Option<SnippetShell> {
    let name = program.rsplit(['/', '\\']).next()?.to_ascii_lowercase();
    match name.strip_suffix(".exe").unwrap_or(&name) {
        "bash" => Some(SnippetShell::Bash),
        "zsh" => Some(SnippetShell::Zsh),
        "fish" => Some(SnippetShell::Fish),
        "pwsh" | "powershell" => Some(SnippetShell::PowerShell),
        "cmd" => Some(SnippetShell::Cmd),
        _ => None,
    }
}

fn platform_for_logo(logo: &str) -> Option<SnippetPlatform> {
    match logo {
        "os_linux" | "os_debian" | "os_ubuntu" | "os_fedora" | "os_rhel" | "os_alpine"
        | "os_arch" | "os_kali" | "os_opensuse" | "os_rocky" | "os_almalinux" | "os_centos"
        | "os_proxmox" => Some(SnippetPlatform::Linux),
        "os_macos" => Some(SnippetPlatform::MacOs),
        "os_windows" | "os_windows_server" => Some(SnippetPlatform::Windows),
        "os_cisco_ios" => Some(SnippetPlatform::CiscoIos),
        "os_cisco_nxos" => Some(SnippetPlatform::CiscoNxOs),
        _ => None,
    }
}

fn is_cisco_platform(platform: Option<SnippetPlatform>) -> bool {
    matches!(
        platform,
        Some(SnippetPlatform::CiscoIos | SnippetPlatform::CiscoIosXe | SnippetPlatform::CiscoNxOs)
    )
}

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

    fn snippet_terminal_context(&self, pane: &TerminalPane) -> SnippetTerminalContext {
        let hints = &pane.snippet_context;
        let platform = hints.platform.or_else(|| match pane.kind {
            SessionKind::Local => match std::env::consts::OS {
                "linux" => Some(SnippetPlatform::Linux),
                "macos" => Some(SnippetPlatform::MacOs),
                "windows" => Some(SnippetPlatform::Windows),
                _ => None,
            },
            SessionKind::WinRm => Some(SnippetPlatform::Windows),
            SessionKind::Ssh | SessionKind::Mosh | SessionKind::Serial | SessionKind::Telnet => {
                self.monitored_snippet_platform(pane.id).or_else(|| {
                    let crate::HostState::Loaded(hosts) = &self.hosts else {
                        return None;
                    };
                    let host = hosts.iter().find(|host| Some(host.id) == pane.host_id)?;
                    // Device icons are advisory. A generic Cisco switch does not
                    // identify an IOS/NX-OS dialect; prefer monitored show-version.
                    platform_for_logo(self.saved_host_logo(host)?)
                })
            }
            SessionKind::RemoteDesktop | SessionKind::Sftp => None,
        });
        let shell = hints.shell.or_else(|| {
            if is_cisco_platform(platform) {
                return Some(SnippetShell::CiscoCli);
            }
            match pane.terminal.shell_integration().reported_shell {
                Some(ReportedShell::Bash) => Some(SnippetShell::Bash),
                Some(ReportedShell::Zsh) => Some(SnippetShell::Zsh),
                Some(ReportedShell::Fish) => Some(SnippetShell::Fish),
                Some(ReportedShell::PowerShell) => Some(SnippetShell::PowerShell),
                None if pane.kind == SessionKind::WinRm => Some(SnippetShell::PowerShell),
                None => hints.launched_shell,
            }
        });
        SnippetTerminalContext { platform, shell }
    }

    fn snippet_settings_for_current_pane(
        &mut self,
        pane_id: u64,
    ) -> Option<&mut PaneSnippetContext> {
        if !self.terminal_snippet_target_is_current(pane_id) {
            return None;
        }
        let tab = self.tabs.get_mut(self.active_tab_idx?)?;
        Some(&mut tab.panes.get_mut(tab.active_pane_idx)?.snippet_context)
    }

    fn snippet_target_settings(
        &self,
        pane: &TerminalPane,
        target: SnippetTerminalContext,
        cx: &mut Context<Self>,
    ) -> Div {
        let id = pane.id;
        let state = &pane.snippet_context;
        let show_all = state.show_all;
        let mut settings = div()
            .flex()
            .flex_col()
            .gap_1()
            .child(
                command_button(
                    "terminal-snippets-show-all",
                    ActionIcon::Show.render(),
                    if show_all {
                        "All packages"
                    } else {
                        "Matching packages"
                    },
                    ButtonVariant::Ghost,
                    show_all,
                )
                .on_click(cx.listener(move |app, _, _, cx| {
                    if let Some(state) = app.snippet_settings_for_current_pane(id) {
                        state.show_all = !state.show_all;
                        state.picker = None;
                        cx.notify();
                    }
                })),
            )
            .child(hint(if show_all {
                "Showing all saved snippets. Review commands before running them."
            } else {
                "Matches this pane’s current OS and shell."
            }));
        if show_all {
            return settings;
        }

        let os = PLATFORMS
            .iter()
            .find(|(value, _)| Some(*value) == target.platform)
            .map_or("Unknown", |(_, label)| *label);
        let shell = SHELLS
            .iter()
            .find(|(value, _)| Some(*value) == target.shell)
            .map_or("Unknown", |(_, label)| *label);
        for (picker, title, selection, choices, overridden) in [
            (
                TargetPicker::Platform,
                "OS",
                os,
                PLATFORMS.map(|(_, label)| label),
                state.platform.is_some(),
            ),
            (
                TargetPicker::Shell,
                "Shell",
                shell,
                SHELLS.map(|(_, label)| label),
                state.shell.is_some(),
            ),
        ] {
            let key = match picker {
                TargetPicker::Platform => "snippet-target-os",
                TargetPicker::Shell => "snippet-target-shell",
            };
            let open = state.picker == Some(picker);
            settings = settings.child(
                command_button(
                    key,
                    if open {
                        ActionIcon::Up
                    } else {
                        ActionIcon::Down
                    }
                    .render(),
                    format!(
                        "{title}: {selection}{}",
                        if overridden { " (manual)" } else { "" }
                    ),
                    ButtonVariant::Ghost,
                    open,
                )
                .on_click(cx.listener(move |app, _, _, cx| {
                    if let Some(state) = app.snippet_settings_for_current_pane(id) {
                        state.picker = if state.picker == Some(picker) {
                            None
                        } else {
                            Some(picker)
                        };
                        cx.notify();
                    }
                })),
            );
            if !open {
                continue;
            }
            for (choice, name) in std::iter::once("Automatic").chain(choices).enumerate() {
                let selected = if choice == 0 {
                    !overridden
                } else {
                    overridden && selection == name
                };
                settings = settings.child(
                    command_button(
                        (key, choice),
                        if selected {
                            ActionIcon::Confirm
                        } else {
                            ActionIcon::Right
                        }
                        .render(),
                        name,
                        ButtonVariant::Ghost,
                        selected,
                    )
                    .on_click(cx.listener(move |app, _, _, cx| {
                        if let Some(state) = app.snippet_settings_for_current_pane(id) {
                            let index = choice.checked_sub(1);
                            match picker {
                                TargetPicker::Platform => {
                                    state.platform = index.map(|index| PLATFORMS[index].0)
                                }
                                TargetPicker::Shell => {
                                    state.shell = index.map(|index| SHELLS[index].0)
                                }
                            }
                            state.picker = None;
                            cx.notify();
                        }
                    })),
                );
            }
        }
        settings
    }

    fn terminal_snippets(&self, pane: &TerminalPane, cx: &mut Context<Self>) -> Div {
        let can_run = pane.session.is_some()
            && !pane.protects_interactive_input()
            && !matches!(pane.kind, SessionKind::Telnet);
        let pane_id = pane.id;
        let target = self.snippet_terminal_context(pane);
        let mut list = div()
            .flex()
            .flex_col()
            .gap_2()
            .child(self.snippet_target_settings(pane, target, cx));
        let mut shown = 0;
        for snippet in &self.snippets {
            let package_name = snippet_package_name(&snippet.tags);
            let package = package_name.as_ref().and_then(|name| {
                self.snippet_package_specs
                    .iter()
                    .find(|package| &package.name == name)
            });
            if !pane.snippet_context.show_all
                && !package.is_some_and(|package| package.compatibility.matches(target))
            {
                continue;
            }
            shown += 1;
            let id = snippet.id;
            let mut row = div().flex().items_center().gap_1().child(
                div()
                    .flex_1()
                    .min_w_0()
                    .flex()
                    .flex_col()
                    .child(label(snippet.name.clone()))
                    .child(
                        div()
                            .truncate()
                            .text_xs()
                            .text_color(rgb(MacTheme::TEXT_SECONDARY))
                            .child(package_name.unwrap_or_else(|| "Unpackaged".to_owned())),
                    ),
            );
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
        if shown == 0 {
            list = list.child(hint(
                "No matching snippets. Set the OS or shell, or show all packages.",
            ));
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
        let integration = pane.terminal.shell_integration();
        if let Some(entries) = integration.live_history() {
            list = list.child(hint("Current shell history · newest first"));
            if entries.is_empty() {
                return list.child(hint("The current shell’s history is empty."));
            }
            return list.children(entries.iter().rev().map(|entry| history_row(entry.clone())));
        }
        if integration.supports_live_history() {
            list = list
                .child(hint("Run shellumi-history in this pane to load the current list, or opt into updates at every prompt."))
                .child(
                    command_button(
                        "copy-live-shell-history-command",
                        Icon::new(IconName::History).size(14.0),
                        "Copy history command",
                        ButtonVariant::Ghost,
                        false,
                    )
                    .on_click(|_, _, cx| {
                        cx.write_to_clipboard(gpui::ClipboardItem::new_string("shellumi-history".into()));
                    }),
                );
        } else {
            list = list.child(hint(
                "Live history needs the current Bash or Zsh hook in Settings → Shell Integration.",
            ));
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
                            "Reload saved host history"
                        } else {
                            "Load saved host history"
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
                    "The current shell hasn’t supplied any history yet.",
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

#[cfg(test)]
mod snippet_context_tests {
    use super::*;

    #[test]
    fn classification_uses_the_launched_local_program_not_remote_ssh_or_wrappers() {
        assert_eq!(
            PaneSnippetContext::for_launch(SessionKind::Local, Some("/usr/bin/zsh")).launched_shell,
            Some(SnippetShell::Zsh)
        );
        assert_eq!(
            PaneSnippetContext::for_launch(
                SessionKind::Local,
                Some(r"C:\Windows\System32\WindowsPowerShell\v1.0\PoWerShell.Exe")
            )
            .launched_shell,
            Some(SnippetShell::PowerShell)
        );
        assert_eq!(
            PaneSnippetContext::for_launch(SessionKind::Local, Some("/usr/bin/env")).launched_shell,
            None
        );
        assert_eq!(
            PaneSnippetContext::for_launch(SessionKind::Ssh, Some("/usr/bin/zsh")).launched_shell,
            None
        );
    }

    #[test]
    fn os_hints_are_explicit_and_generic_cisco_cannot_identify_the_dialect() {
        assert_eq!(platform_for_logo("os_ubuntu"), Some(SnippetPlatform::Linux));
        assert_eq!(
            platform_for_logo("os_cisco_ios"),
            Some(SnippetPlatform::CiscoIos)
        );
        assert_eq!(
            platform_for_logo("os_cisco_nxos"),
            Some(SnippetPlatform::CiscoNxOs)
        );
        assert_eq!(platform_for_logo("os_cisco_switch"), None);
        assert_eq!(platform_for_logo("ubuntu-prod"), None);
    }
}
