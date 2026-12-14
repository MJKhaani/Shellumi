//! Edit the terminal compatibility of a vault-owned snippet package.
use super::{InspectorMode, InspectorTarget};
use crate::{Shellumi, TextInput};
use gpui::{div, prelude::*, Context, Div, Entity, IntoElement};
use shellumi_core::snippet::{
    SnippetCompatibility, SnippetPackageRecord, SnippetPlatform, SnippetShell,
};
use shellumi_ui::components::action_icon::ActionIcon;
use shellumi_ui::components::button::{AppButton, ButtonVariant};
use shellumi_ui::components::inspector_shell::InspectorShell;

pub(crate) struct PackageEditor {
    pub(crate) name: Entity<TextInput>,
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

pub(crate) fn compatibility_summary(value: SnippetCompatibility) -> String {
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
    pub(crate) fn can_edit_snippet_packages(&self) -> bool {
        !self.is_active_vault_remote()
            && self.unlock_vault_modal.is_none()
            && self.active_vault_keys.contains_key(&self.active_vault_id)
    }

    pub(crate) fn open_package_inspector(
        &mut self,
        existing_name: Option<String>,
        mode: InspectorMode,
        cx: &mut Context<Self>,
    ) {
        let existing = existing_name.as_deref().and_then(|name| {
            self.snippet_package_specs
                .iter()
                .find(|package| package.name == name)
        });
        if (mode != InspectorMode::Create && existing.is_none())
            || (mode != InspectorMode::View && !self.can_edit_snippet_packages())
            || self.inspector_coordinator.is_saving()
        {
            return;
        }
        let compatibility = existing
            .map(|record| record.compatibility)
            .unwrap_or_default();
        if self.inspector_coordinator.open(
            self.active_vault_id.clone(),
            InspectorTarget::SnippetPackage(existing_name.clone()),
            mode,
            None,
        ) {
            self.clear_inspector_forms();
            self.desktop.selected_snippet = None;
            if let Some(name) = &existing_name {
                self.desktop.snippet_package = Some(name.clone());
            }
            if mode != InspectorMode::View {
                let name = cx.new(|cx| {
                    TextInput::new(cx, existing_name.as_deref().unwrap_or(""), "Package name")
                });
                self.observe_inspector_inputs([&name], cx);
                self.desktop.package_editor = Some(PackageEditor {
                    name,
                    existing_name,
                    compatibility,
                    saving: false,
                    error: None,
                });
            }
            self.invalidate_layout();
        }
        cx.notify();
    }

    pub(crate) fn render_snippet_package_inspector(
        &self,
        name: Option<&str>,
        mode: InspectorMode,
        cx: &mut Context<Self>,
    ) -> Div {
        use crate::ui::components::form::{error_notice, required_field, simple_field};
        let close = InspectorShell::close_button(
            "snippet-package-inspector-close",
            mode != InspectorMode::View,
            |app: &mut Self, _, _, cx| app.inspector_back(cx),
            cx,
        );
        if mode == InspectorMode::View {
            let Some(record) = self
                .snippet_package_specs
                .iter()
                .find(|record| Some(record.name.as_str()) == name)
            else {
                return InspectorShell::new(
                    InspectorShell::header(
                        "Package unavailable",
                        None::<&str>,
                        None,
                        None,
                        Some(close),
                    ),
                    div().child("This package is no longer in the vault."),
                    None::<Div>,
                    self.current_inspector_width,
                );
            };
            let name = record.name.clone();
            let member_count = self
                .snippets
                .iter()
                .filter(|snippet| {
                    shellumi_core::snippet::snippet_package_name(&snippet.tags).as_deref()
                        == Some(name.as_str())
                })
                .count();
            let body = div()
                .flex()
                .flex_col()
                .gap_3()
                .child(simple_field(
                    "Terminal compatibility",
                    div().child(compatibility_summary(record.compatibility)),
                ))
                .child(simple_field(
                    "Snippets",
                    div().child(member_count.to_string()),
                ));
            let footer = self.can_edit_snippet_packages().then(|| {
                let edit = AppButton::with_icon(
                    "edit-snippet-package",
                    "Edit package",
                    ButtonVariant::Primary,
                    ActionIcon::Edit,
                )
                .on_click(cx.listener(move |app, _, _, cx| {
                    app.open_package_inspector(Some(name.clone()), InspectorMode::Edit, cx);
                }));
                InspectorShell::footer(edit, None::<Div>, None)
            });
            return InspectorShell::new(
                InspectorShell::header(
                    record.name.clone(),
                    Some("Snippet package"),
                    None,
                    None,
                    Some(close),
                ),
                body,
                footer,
                self.current_inspector_width,
            );
        }
        let Some(form) = self.desktop.package_editor.as_ref() else {
            return div();
        };
        let options = || div().flex().flex_wrap().gap_1p5().min_w_0();
        let mut platform_group = options();
        for (index, (value, label)) in PLATFORMS.iter().copied().enumerate() {
            let selected = form.compatibility.platform == value;
            let control = AppButton::control(
                ("snippet-package-platform", index),
                ButtonVariant::Secondary,
                shellumi_ui::components::button::ButtonSize::Sm,
                selected,
            )
            .child(label)
            .on_click(cx.listener(move |app, _, _, cx| {
                if let Some(editor) = &mut app.desktop.package_editor {
                    if !editor.saving && editor.compatibility.platform != value {
                        editor.compatibility.platform = value;
                        editor.error = None;
                        app.inspector_mark_dirty(cx);
                    }
                }
            }));
            platform_group = platform_group.child(control);
        }
        let mut shell_group = options();
        for (index, (value, label)) in SHELLS.iter().copied().enumerate() {
            let selected = form.compatibility.shell == value;
            let control = AppButton::control(
                ("snippet-package-shell", index),
                ButtonVariant::Secondary,
                shellumi_ui::components::button::ButtonSize::Sm,
                selected,
            )
            .child(label)
            .on_click(cx.listener(move |app, _, _, cx| {
                if let Some(editor) = &mut app.desktop.package_editor {
                    if !editor.saving && editor.compatibility.shell != value {
                        editor.compatibility.shell = value;
                        editor.error = None;
                        app.inspector_mark_dirty(cx);
                    }
                }
            }));
            shell_group = shell_group.child(control);
        }
        let body = div()
            .flex()
            .flex_col()
            .gap_3()
            .child(required_field("Package name", form.name.clone()))
            .child(simple_field("OS or platform", platform_group))
            .child(simple_field("Shell or device CLI", shell_group))
            .child(div().text_xs().child(
                "In the terminal’s Snippets panel, a package appears when both settings match.",
            ))
            .children(form.error.as_ref().map(|error| error_notice(error.clone())));
        let title = if mode == InspectorMode::Create {
            "New package"
        } else {
            "Edit package"
        };
        let footer = if form.saving {
            InspectorShell::footer_surface().child("Saving…")
        } else {
            let cancel = AppButton::with_icon(
                "cancel-package-editor",
                "Cancel",
                ButtonVariant::Ghost,
                ActionIcon::Close,
            )
            .on_click(cx.listener(|app, _, _, cx| app.inspector_back(cx)));
            let save = AppButton::with_icon(
                "save-package-editor",
                if mode == InspectorMode::Create {
                    "Create package"
                } else {
                    "Save changes"
                },
                ButtonVariant::Primary,
                ActionIcon::Save,
            )
            .on_click(cx.listener(|app, _, _, cx| app.persist_package_editor(cx)));
            InspectorShell::footer(save, Some(cancel), None)
        };
        InspectorShell::new(
            InspectorShell::header(
                title,
                Some("Terminal compatibility"),
                None,
                None,
                Some(close),
            ),
            body,
            Some(footer),
            self.current_inspector_width,
        )
    }

    pub(crate) fn persist_package_editor(&mut self, cx: &mut Context<Self>) {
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
        let original = form.existing_name.clone();
        let name = form.name.read(cx).value().trim().to_owned();
        if name.is_empty() {
            form.error = Some("Enter a package name.".into());
            cx.notify();
            return;
        }
        if self.snippet_package_specs.iter().any(|package| {
            Some(package.name.as_str()) != original.as_deref()
                && package.name.eq_ignore_ascii_case(&name)
        }) {
            form.error = Some("A package with that name already exists.".into());
            cx.notify();
            return;
        }
        let record = SnippetPackageRecord {
            name: name.clone(),
            compatibility: form.compatibility,
        };
        let Some(inspector_generation) = self.inspector_coordinator.start_save() else {
            return;
        };
        form.saving = true;
        form.error = None;
        cx.notify();
        let task_vault = vault.clone();
        let task_original = original.clone();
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
                    .save_snippet_package_from_editor(task_original.as_deref(), &record)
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
                        if let Some(original) =
                            original.as_deref().filter(|original| *original != name)
                        {
                            for snippet in &mut app.snippets {
                                if shellumi_core::snippet::snippet_package_name(&snippet.tags)
                                    .as_deref()
                                    == Some(original)
                                {
                                    // The storage transaction already validated the new name.
                                    let _ = shellumi_core::snippet::assign_snippet_package(
                                        &mut snippet.tags,
                                        Some(&name),
                                    );
                                }
                            }
                        }
                        app.snippet_package_specs.retain(|old| {
                            old.name != package.name
                                && Some(old.name.as_str()) != original.as_deref()
                        });
                        app.snippet_package_specs.push(package);
                        let pending = if app.inspector_coordinator.complete_save(
                            &vault,
                            inspector_generation,
                            InspectorTarget::SnippetPackage(Some(name.clone())),
                        ) {
                            app.desktop.snippet_package = Some(name);
                            app.desktop.package_editor = None;
                            app.inspector_coordinator.take_pending_guard()
                        } else {
                            None
                        };
                        if let Some(pending) = pending {
                            app.apply_navigation_request(pending, None, cx);
                        }
                        app.desktop.message = Some("Snippet package saved.".into());
                        tracing::debug!("Saved snippet package compatibility");
                    }
                    Err(error) => {
                        tracing::warn!("Could not save snippet package compatibility");
                        if app.inspector_coordinator.fail_save(
                            &vault,
                            inspector_generation,
                            error.clone(),
                        ) {
                            if let Some(form) = &mut app.desktop.package_editor {
                                form.saving = false;
                                form.error = Some(error);
                            }
                        }
                    }
                }
                cx.notify();
            });
        })
        .detach();
    }
}
