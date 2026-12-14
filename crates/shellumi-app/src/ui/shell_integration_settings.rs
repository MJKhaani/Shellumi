//! Shell hook setup and offline examples, embedded in the Settings scroll view.
use super::*;
use gpui::{Div, SharedString, Stateful};
use shellumi_ui::components::{
    action_icon::ActionIcon,
    button::{AppButton, ButtonSize, ButtonVariant},
    notice::{notice_card, NoticeKind},
};

fn section(title: &'static str) -> Div {
    div()
        .w_full()
        .min_w_0()
        .flex_shrink_0()
        .flex()
        .flex_col()
        .gap_3()
        .p_4()
        .rounded_lg()
        .bg(rgb(MacTheme::SURFACE))
        .border_1()
        .border_color(rgb(MacTheme::SEPARATOR))
        .child(
            div()
                .text_sm()
                .font_weight(FontWeight::SEMIBOLD)
                .child(title),
        )
}

fn detail(label: impl Into<SharedString>) -> Div {
    div()
        .min_w_0()
        .text_sm()
        .text_color(rgb(MacTheme::TEXT_SECONDARY))
        .child(label.into())
}

fn eyebrow(label: &'static str) -> Div {
    div()
        .text_xs()
        .font_weight(FontWeight::SEMIBOLD)
        .text_color(rgb(MacTheme::TEXT_SECONDARY))
        .child(label)
}

fn code_surface() -> Div {
    div()
        .w_full()
        .min_w_0()
        .p_3()
        .rounded_md()
        .border_1()
        .border_color(rgb(MacTheme::SEPARATOR))
        .bg(rgb(MacTheme::CONTENT_BG))
        .font_family(crate::MONOSPACE_FONT)
        .text_xs()
}

fn marker_row(title: &'static str, value: impl Into<SharedString>) -> Div {
    div()
        .min_w_0()
        .flex()
        .flex_col()
        .gap_1()
        .pb_2()
        .border_b_1()
        .border_color(rgb(MacTheme::SEPARATOR))
        .child(eyebrow(title))
        .child(div().min_w_0().text_sm().child(value.into()))
}

fn choice(id: impl Into<gpui::ElementId>, label: &'static str, selected: bool) -> Stateful<Div> {
    AppButton::control(id, ButtonVariant::Ghost, ButtonSize::Sm, selected).child(label)
}

fn shell_hook_setup(shell: &str) -> (&'static str, &'static str, &'static str) {
    match shell {
        "bash" => (
            "~/.bashrc",
            r#"eval "$(shellumi-cli shell-hook bash)""#,
            generate_bash_hook(),
        ),
        "fish" => (
            "~/.config/fish/config.fish",
            "shellumi-cli shell-hook fish | source",
            generate_fish_hook(),
        ),
        _ => (
            "~/.zshrc",
            r#"eval "$(shellumi-cli shell-hook zsh)""#,
            generate_zsh_hook(),
        ),
    }
}

impl Shellumi {
    pub(crate) fn render_shell_integration_settings(&self, cx: &mut Context<Self>) -> Div {
        let settings = &self.shell_integration_settings;
        let mut tabs = div()
            .flex()
            .flex_wrap()
            .items_center()
            .gap_1()
            .pb_2()
            .border_b_1()
            .border_color(rgb(MacTheme::SEPARATOR));
        for (i, (tab, label, icon)) in [
            (
                ShellIntegrationTab::Hooks,
                "Shell Hooks",
                ActionIcon::Terminal,
            ),
            (
                ShellIntegrationTab::OscMarkers,
                "Prompt Markers",
                ActionIcon::Show,
            ),
            (
                ShellIntegrationTab::PasswordDetection,
                "Password Prompts",
                ActionIcon::Lock,
            ),
            (
                ShellIntegrationTab::Autocomplete,
                "Autocomplete",
                ActionIcon::Confirm,
            ),
        ]
        .into_iter()
        .enumerate()
        {
            tabs = tabs.child(
                AppButton::control(
                    ("shell-integration-tab", i),
                    ButtonVariant::Ghost,
                    ButtonSize::Md,
                    settings.active_tab == tab,
                )
                .child(icon.render())
                .child(label)
                .on_click(cx.listener(move |app, _, _, cx| app.set_shell_integration_tab(tab, cx))),
            );
        }

        let body = match settings.active_tab {
            ShellIntegrationTab::Hooks => {
                let (path, command, script) = shell_hook_setup(&settings.selected_shell);
                let mut shells = div().flex().flex_wrap().gap_1();
                for (i, (shell, label)) in [("zsh", "Zsh"), ("bash", "Bash"), ("fish", "Fish")]
                    .into_iter()
                    .enumerate()
                {
                    shells = shells.child(
                        choice(
                            ("shell-integration-shell", i),
                            label,
                            settings.selected_shell == shell,
                        )
                        .on_click(cx.listener(move |app, _, _, cx| {
                            app.set_shell_integration_shell(shell, cx)
                        })),
                    );
                }
                let show_preview = settings.show_hook_preview;
                div()
                    .w_full()
                    .min_w_0()
                    .flex()
                    .flex_col()
                    .gap_3()
                    .child(
                        section("Set up a shell hook")
                            .child(detail("Recognize prompts, working directories, and command exit codes. Shellumi does not install hooks or edit your shell configuration."))
                            .child(div().flex().flex_col().gap_1().child(eyebrow("Shell")).child(shells))
                            .child(detail(format!(
                                "With the Shellumi CLI installed on the machine running this shell, add this line to {path} and open a new shell."
                            )))
                            .child(code_surface().child(command))
                            .child(
                                div().flex().flex_wrap().gap_2()
                                    .child(
                                        AppButton::new(
                                            "copy-shell-hook-setup",
                                            if settings.setup_command_copied { "Copied" } else { "Copy setup command" },
                                            ButtonVariant::Secondary,
                                        ).on_click(cx.listener(move |app, _, _, cx| {
                                            cx.write_to_clipboard(gpui::ClipboardItem::new_string(command.to_owned()));
                                            app.shell_integration_settings.setup_command_copied = true;
                                            tracing::debug!("Copied Shell Integration setup command");
                                            cx.notify();
                                        })),
                                    )
                                    .child(
                                        AppButton::with_icon(
                                            "toggle-shell-hook-preview",
                                            if show_preview { "Hide script" } else { "Preview script" },
                                            ButtonVariant::Ghost,
                                            if show_preview { ActionIcon::Hide } else { ActionIcon::Show },
                                        ).on_click(cx.listener(|app, _, _, cx| {
                                            app.shell_integration_settings.show_hook_preview =
                                                !app.shell_integration_settings.show_hook_preview;
                                            cx.notify();
                                        })),
                                    ),
                            )
                            .when(show_preview, |card| {
                                card.child(
                                    code_surface()
                                        .id(SharedString::from(format!("shell-hook-preview-{}", settings.selected_shell)))
                                        .max_h(px(200.0))
                                        .overflow_y_scroll()
                                        .child(script),
                                )
                            }),
                    )
                    .when(settings.selected_shell != "fish", |body| {
                        body.child(notice_card(
                            NoticeKind::Info,
                            None,
                            "Live history is off by default. Run shellumi-history in the shell to load it once, or set SHELLUMI_LIVE_HISTORY=1 before loading the hook to refresh after each prompt. History can contain secrets.",
                        ))
                    })
            }
            ShellIntegrationTab::OscMarkers => {
                let pane = settings
                    .source_pane
                    .and_then(|(tab_id, pane_id, vault_generation)| {
                        if vault_generation != self.vault_load_generation {
                            return None;
                        }
                        self.tabs
                            .iter()
                            .find(|tab| tab.id == tab_id)?
                            .panes
                            .iter()
                            .find(|pane| pane.id == pane_id)
                    });
                section("Prompt markers")
                    .child(detail("OSC 133 reports prompt and command boundaries and exit codes. OSC 7 reports the working directory."))
                    .child(if let Some(pane) = pane {
                        let terminal = &pane.terminal;
                        div()
                            .min_w_0()
                            .flex()
                            .flex_col()
                            .gap_2()
                            .child(marker_row("Source pane", pane.name.clone()))
                            .child(marker_row("Directory", terminal.current_working_directory().unwrap_or("Not reported").to_owned()))
                            .child(marker_row("Exit code", terminal.last_exit_code().map_or_else(|| "Not reported".to_owned(), |code| code.to_string())))
                            .child(marker_row("Marker", format!("{:?}", terminal.prompt_mark())))
                            .child(marker_row("Reported commands", terminal.command_history().len().to_string()))
                    } else {
                        notice_card(
                            NoticeKind::Info,
                            None,
                            "No source pane. To see live details, open Shell Integration Settings from the Command Palette while a terminal pane is active.",
                        )
                    })
            }
            ShellIntegrationTab::PasswordDetection => {
                let mut samples = div().flex().flex_wrap().gap_1();
                for (i, (sample, label)) in [
                    ("[sudo] password for admin:", "Sudo"),
                    ("user@example.com's password:", "SSH password"),
                    (
                        "Enter passphrase for key '/home/user/.ssh/id_ed25519':",
                        "Key passphrase",
                    ),
                    ("Enter 6-digit MFA verification code:", "MFA code"),
                    ("Password: ", "Generic password"),
                    ("ready for input", "Ordinary output"),
                ]
                .into_iter()
                .enumerate()
                {
                    samples = samples.child(
                        choice(
                            ("shell-prompt-sample", i),
                            label,
                            settings.test_prompt_input == sample,
                        )
                        .on_click(cx.listener(move |app, _, _, cx| {
                            app.update_test_prompt_input(sample, cx);
                        })),
                    );
                }
                let result = match settings.detected_prompt_kind {
                    Some(PasswordPromptKind::Sudo) => "Sudo password prompt",
                    Some(PasswordPromptKind::Ssh) => "SSH authentication prompt",
                    Some(PasswordPromptKind::KeyPassphrase) => "SSH key passphrase prompt",
                    Some(PasswordPromptKind::MfaCode) => "Multi-factor authentication prompt",
                    Some(PasswordPromptKind::GenericPassword) => "Generic password prompt",
                    None => "No password prompt detected",
                };
                section("Try password prompt detection")
                    .child(detail("Choose a sample. Classification is passive and does not send credentials to the terminal."))
                    .child(samples)
                    .child(eyebrow("Sample output"))
                    .child(code_surface().child(settings.test_prompt_input.clone()))
                    .child(marker_row("Detection result", result))
            }
            ShellIntegrationTab::Autocomplete => {
                let mut queries = div().flex().flex_wrap().gap_1();
                for (i, (query, label)) in [
                    ("git ", "git"),
                    ("docker ", "docker"),
                    ("cargo ", "cargo"),
                    ("ssh ", "ssh"),
                    ("systemctl ", "systemctl"),
                ]
                .into_iter()
                .enumerate()
                {
                    queries = queries.child(
                        choice(
                            ("shell-completion-query", i),
                            label,
                            settings.test_query_input == query,
                        )
                        .on_click(cx.listener(move |app, _, _, cx| {
                            app.update_test_autocomplete_query(query, cx);
                        })),
                    );
                }
                let mut results = div()
                    .id("shell-completion-results")
                    .max_h(px(240.0))
                    .overflow_y_scroll()
                    .flex()
                    .flex_col()
                    .gap_1();
                if settings.autocomplete_results.is_empty() {
                    results = results.child(detail("No built-in suggestions for this sample."));
                }
                for item in &settings.autocomplete_results {
                    results = results.child(
                        div()
                            .flex()
                            .flex_wrap()
                            .gap_x_3()
                            .gap_y_1()
                            .py_2()
                            .border_b_1()
                            .border_color(rgb(MacTheme::SEPARATOR))
                            .child(
                                div()
                                    .text_xs()
                                    .font_family(crate::MONOSPACE_FONT)
                                    .child(item.display_label.clone()),
                            )
                            .child(detail(item.description.clone().unwrap_or_default())),
                    );
                }
                section("Try offline autocomplete")
                    .child(detail("These examples use built-in suggestions only. They do not run commands or read terminal history."))
                    .child(queries)
                    .child(eyebrow("Suggestions"))
                    .child(results)
            }
        };

        div()
            .flex()
            .flex_col()
            .gap_3()
            .w_full()
            .min_w_0()
            .child(tabs)
            .child(body)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hook_setup_matches_the_selected_shell_and_cli_binary() {
        for (shell, expected_path) in [
            ("zsh", "~/.zshrc"),
            ("bash", "~/.bashrc"),
            ("fish", "~/.config/fish/config.fish"),
        ] {
            let (path, command, script) = shell_hook_setup(shell);
            assert_eq!(path, expected_path);
            assert!(command.contains(&format!("shellumi-cli shell-hook {shell}")));
            assert!(script.contains("133;A"));
            assert_eq!(command.ends_with("| source"), shell == "fish");
        }
    }
}
