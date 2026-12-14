//! Shell hook setup and offline examples, embedded in the Settings scroll view.
use super::*;
use gpui::{Div, SharedString, Stateful};
use shellumi_ui::components::button::{AppButton, ButtonSize, ButtonVariant};

fn section(title: &'static str) -> Div {
    div()
        .w_full()
        .min_w_0()
        .flex_shrink_0()
        .flex()
        .flex_col()
        .gap_2()
        .p_3()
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
        .text_xs()
        .text_color(rgb(MacTheme::TEXT_SECONDARY))
        .child(label.into())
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
        let mut tabs = div().flex().flex_wrap().gap_1();
        for (i, (tab, label)) in [
            (ShellIntegrationTab::Hooks, "Shell Hooks"),
            (ShellIntegrationTab::OscMarkers, "Prompt Markers"),
            (ShellIntegrationTab::PasswordDetection, "Password Prompts"),
            (ShellIntegrationTab::Autocomplete, "Autocomplete"),
        ]
        .into_iter()
        .enumerate()
        {
            tabs = tabs.child(
                choice(
                    ("shell-integration-tab", i),
                    label,
                    settings.active_tab == tab,
                )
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
                section("Set up a shell hook")
                    .child(detail("Shell hooks let Shellumi recognize prompts, working directories, and command completion status."))
                    .child(shells)
                    .child(detail(format!(
                        "On the machine that runs this shell, put the following line in {path}, then open a new shell. The Shellumi CLI must be installed there."
                    )))
                    .child(div().px_2().py_1().rounded_sm().bg(rgb(MacTheme::INPUT_BG))
                        .font_family(crate::MONOSPACE_FONT).text_xs().child(command))
                    .child(div().flex().child(
                        AppButton::new("copy-shell-hook-setup", "Copy setup command", ButtonVariant::Secondary)
                            .on_click(move |_, _, cx| {
                                cx.write_to_clipboard(gpui::ClipboardItem::new_string(command.to_owned()));
                            }),
                    ))
                    .child(detail("Hook preview. Shellumi does not edit your shell configuration."))
                    .when(settings.selected_shell != "fish", |section| {
                        section.child(detail("Current shell history is off by default. Set SHELLUMI_LIVE_HISTORY=1 before the hook in your shell config to refresh History at each prompt, or run shellumi-history manually to load once. Commands can contain secrets."))
                    })
                    .child(div().id("shell-hook-preview").max_h(px(220.0)).overflow_y_scroll()
                        .p_2().rounded_md().bg(rgb(MacTheme::CONTENT_BG))
                        .text_xs().font_family(crate::MONOSPACE_FONT).child(script))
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
                section("Prompt markers and working directory")
                    .child(detail("OSC 133 marks where the prompt starts, where command input starts, when the shell runs the command, and when the command finishes (with its exit code)."))
                    .child(detail("OSC 7 tells Shellumi the shell’s current working directory."))
                    .child(if let Some(pane) = pane {
                        let terminal = &pane.terminal;
                        detail(format!(
                            "Source pane: {} · Directory: {} · Exit: {} · Mark: {:?} · Reported commands: {}",
                            pane.name,
                            terminal.current_working_directory().unwrap_or("Not reported"),
                            terminal.last_exit_code().map_or_else(|| "Not reported".to_owned(), |code| code.to_string()),
                            terminal.prompt_mark(),
                            terminal.command_history().len(),
                        ))
                    } else {
                        detail("For live details, open Shell Integration Settings from the Command Palette while a terminal pane is active.")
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
                    .child(div().text_xs().font_family(crate::MONOSPACE_FONT)
                        .child(settings.test_prompt_input.clone()))
                    .child(detail(result))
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
                            .gap_2()
                            .py_1()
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
