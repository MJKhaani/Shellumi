//! Edit the terminal compatibility of a vault-owned snippet package.
use super::*;
use shellumi_core::snippet::{
    SnippetCompatibility, SnippetPackageRecord, SnippetPlatform, SnippetShell,
};
use shellumi_ui::components::action_icon::ActionIcon;
use shellumi_ui::components::button::{AppButton, ButtonVariant};

pub(crate) struct PackageEditor {
    name: Entity<TextInput>,
    existing_name: Option<String>,
    compatibility: SnippetCompatibility,
    saving: bool,
    error: Option<String>,
}

const PLATFORMS: &[(SnippetPlatform, &str)] = &[
    (SnippetPlatform::Any, "Any platform"),
    (SnippetPlatform::Linux, "Linux"),
    (SnippetPlatform::MacOs, "macOS"),
    (SnippetPlatform::Windows, "Windows"),
    (SnippetPlatform::CiscoIos, "Cisco IOS"),
    (SnippetPlatform::CiscoIosXe, "Cisco IOS XE"),
    (SnippetPlatform::CiscoNxOs, "Cisco NX-OS"),
];
const SHELLS: &[(SnippetShell, &str)] = &[
    (SnippetShell::Any, "Any shell"),
    (SnippetShell::Bash, "Bash"),
    (SnippetShell::Zsh, "Zsh"),
    (SnippetShell::Fish, "Fish"),
    (SnippetShell::PowerShell, "PowerShell"),
    (SnippetShell::Cmd, "CMD"),
    (SnippetShell::CiscoCli, "Cisco CLI"),
];

pub(super) fn compatibility_summary(value: SnippetCompatibility) -> String {
    let platform = PLATFORMS
        .iter()
        .find_map(|(kind, label)| (*kind == value.platform).then_some(*label))
        .unwrap_or("Other platform");
    let shell = SHELLS
        .iter()
        .find_map(|(kind, label)| (*kind == value.shell).then_some(*label))
        .unwrap_or("Other shell");
    format!("{platform} · {shell}")
}

impl Shellumi {
    pub(super) fn open_package_editor(
        &mut self,
        existing_name: Option<String>,
        cx: &mut Context<Self>,
    ) {
        if self.is_active_vault_remote()
            || self.unlock_vault_modal.is_some()
            || !self.active_vault_keys.contains_key(&self.active_vault_id)
            || self
                .desktop
                .package_editor
                .as_ref()
                .is_some_and(|form| form.saving)
        {
            return;
        }
        let compatibility = existing_name
            .as_deref()
            .and_then(|name| {
                self.snippet_package_specs
                    .iter()
                    .find(|package| package.name == name)
            })
            .map(|package| package.compatibility)
            .unwrap_or_default();
        let name =
            cx.new(|cx| TextInput::new(cx, existing_name.as_deref().unwrap_or(""), "Package name"));
        self.desktop.package_editor = Some(PackageEditor {
            name,
            existing_name,
            compatibility,
            saving: false,
            error: None,
        });
        cx.notify();
    }

    pub(super) fn render_package_editor(&self, cx: &mut Context<Self>) -> Option<gpui::Div> {
        use crate::ui::components::form::{error_notice, required_field};
        let form = self.desktop.package_editor.as_ref()?;
        let mut platform_group = action_group();
        for (index, (value, label)) in PLATFORMS.iter().copied().enumerate() {
            let control = AppButton::control(
                ("snippet-package-platform", index),
                ButtonVariant::Secondary,
                shellumi_ui::components::button::ButtonSize::Sm,
                form.compatibility.platform == value,
            )
            .child(label)
            .on_click(cx.listener(move |app, _, _, cx| {
                if let Some(editor) = &mut app.desktop.package_editor {
                    if !editor.saving {
                        editor.compatibility.platform = value;
                        editor.error = None;
                    }
                }
                cx.notify();
            }));
            platform_group = platform_group.child(control);
        }
        let mut shell_group = action_group();
        for (index, (value, label)) in SHELLS.iter().copied().enumerate() {
            let control = AppButton::control(
                ("snippet-package-shell", index),
                ButtonVariant::Secondary,
                shellumi_ui::components::button::ButtonSize::Sm,
                form.compatibility.shell == value,
            )
            .child(label)
            .on_click(cx.listener(move |app, _, _, cx| {
                if let Some(editor) = &mut app.desktop.package_editor {
                    if !editor.saving {
                        editor.compatibility.shell = value;
                        editor.error = None;
                    }
                }
                cx.notify();
            }));
            shell_group = shell_group.child(control);
        }
        let mut editor = panel()
            .w_full()
            .min_w_0()
            .flex()
            .flex_col()
            .gap_3()
            .child(heading(form.existing_name.as_ref().map_or_else(
                || "New package".into(),
                |name| format!("{name} · Terminal compatibility"),
            )));
        if form.existing_name.is_none() {
            editor = editor.child(required_field("Package name", form.name.clone()));
        }
        editor = editor
            .child(muted(
                "Show these snippets only in terminals that match both settings.",
            ))
            .child(heading("OS or platform"))
            .child(platform_group)
            .child(heading("Shell or device CLI"))
            .child(shell_group)
            .children(form.error.as_ref().map(|error| error_notice(error.clone())));
        let controls = if form.saving {
            action_group().child(muted("Saving…"))
        } else {
            action_group()
                .child(
                    AppButton::with_icon(
                        "cancel-package-editor",
                        "Cancel",
                        ButtonVariant::Secondary,
                        ActionIcon::Close,
                    )
                    .on_click(cx.listener(|app, _, _, cx| {
                        app.desktop.package_editor = None;
                        cx.notify();
                    })),
                )
                .child(
                    AppButton::with_icon(
                        "save-package-editor",
                        "Save package",
                        ButtonVariant::Primary,
                        ActionIcon::Save,
                    )
                    .on_click(cx.listener(|app, _, _, cx| app.persist_package_editor(cx))),
                )
        };
        Some(editor.child(controls))
    }

    fn persist_package_editor(&mut self, cx: &mut Context<Self>) {
        if self.is_active_vault_remote() || self.unlock_vault_modal.is_some() {
            return;
        }
        let vault = self.active_vault_id.clone();
        let generation = self.vault_load_generation;
        let (Some(path), Some(key)) = (
            self.active_vault_db_path(),
            self.active_vault_keys.get(&vault).cloned(),
        ) else {
            return;
        };
        let Some(form) = self.desktop.package_editor.as_mut() else {
            return;
        };
        if form.saving {
            return;
        }
        let name = form
            .existing_name
            .clone()
            .unwrap_or_else(|| form.name.read(cx).value().trim().to_owned());
        if name.is_empty() {
            form.error = Some("Enter a package name.".into());
            cx.notify();
            return;
        }
        let create = form.existing_name.is_none();
        if create
            && self
                .snippet_package_specs
                .iter()
                .any(|package| package.name.eq_ignore_ascii_case(&name))
        {
            form.error = Some("A package with that name already exists.".into());
            cx.notify();
            return;
        }
        let record = SnippetPackageRecord {
            name: name.clone(),
            compatibility: form.compatibility,
        };
        form.saving = true;
        form.error = None;
        cx.notify();
        let task_vault = vault.clone();
        let task = cx.background_executor().spawn(async move {
            let runtime = tokio::runtime::Builder::new_current_thread()
                .build()
                .map_err(|err| err.to_string())?;
            runtime.block_on(async move {
                let mut store =
                    shellumi_storage::HostStore::open_existing_with_key(&path, Some(&key))
                        .await
                        .map_err(|err| err.to_string())?;
                store.set_vault_id(
                    shellumi_core::VaultId::new(&task_vault).map_err(|err| err.to_string())?,
                );
                store
                    .save_snippet_package(&record)
                    .await
                    .map_err(|err| err.to_string())?;
                Ok::<_, String>(record)
            })
        });
        cx.spawn(async move |app, cx| {
            let result = task.await;
            let _ = app.update(cx, |app, cx| {
                if app.active_vault_id != vault || app.vault_load_generation != generation {
                    tracing::debug!("Discarded stale snippet package save completion");
                    return;
                }
                match result {
                    Ok(package) => {
                        app.snippet_package_specs
                            .retain(|old| old.name != package.name);
                        app.snippet_package_specs.push(package);
                        app.desktop.snippet_package = Some(name);
                        app.desktop.package_editor = None;
                        app.desktop.message = Some("Snippet package saved.".into());
                        tracing::debug!("Saved snippet package compatibility");
                    }
                    Err(error) => {
                        tracing::warn!("Could not save snippet package compatibility");
                        if let Some(form) = &mut app.desktop.package_editor {
                            form.saving = false;
                            form.error = Some(error);
                        }
                    }
                }
                cx.notify();
            });
        })
        .detach();
    }
}
