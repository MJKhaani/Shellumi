//! Local preview state for the Shell Integration settings category.
use super::*;

impl Default for ShellIntegrationSettingsState {
    fn default() -> Self {
        Self {
            source_pane: None,
            active_tab: ShellIntegrationTab::Hooks,
            selected_shell: "zsh".to_string(),
            show_hook_preview: false,
            setup_command_copied: false,
            test_prompt_input: "[sudo] password for admin:".to_string(),
            detected_prompt_kind: Some(PasswordPromptKind::Sudo),
            test_query_input: "git ".to_string(),
            autocomplete_results: AutocompleteEngine::new()
                .complete(&AutocompleteContext::new("git ", 4)),
        }
    }
}

impl Shellumi {
    pub(crate) fn set_shell_integration_tab(
        &mut self,
        tab: ShellIntegrationTab,
        cx: &mut Context<Self>,
    ) {
        self.shell_integration_settings.active_tab = tab;
        cx.notify();
    }

    pub(crate) fn set_shell_integration_shell(&mut self, shell: &str, cx: &mut Context<Self>) {
        self.shell_integration_settings.selected_shell = shell.to_string();
        self.shell_integration_settings.setup_command_copied = false;
        cx.notify();
    }

    pub(crate) fn update_test_prompt_input(&mut self, input: &str, cx: &mut Context<Self>) {
        self.shell_integration_settings.test_prompt_input = input.to_string();
        self.shell_integration_settings.detected_prompt_kind =
            PasswordPromptDetector::detect(input).map(|p| p.kind);
        cx.notify();
    }

    pub(crate) fn update_test_autocomplete_query(&mut self, query: &str, cx: &mut Context<Self>) {
        self.shell_integration_settings.test_query_input = query.to_string();
        self.shell_integration_settings.autocomplete_results =
            AutocompleteEngine::new().complete(&AutocompleteContext::new(query, query.len()));
        cx.notify();
    }
}
