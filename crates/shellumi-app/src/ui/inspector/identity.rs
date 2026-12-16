#![allow(dead_code)]
//! Identity inspector rendering and actions for View, Edit, and Create modes.

use crate::theme::{
    accent_blue, caption, danger, rgb, subheader, surface, text_primary, text_secondary, MacTheme,
};
use crate::ui::components::button::{AppButton, ButtonSize, ButtonVariant};
use crate::ui::components::form::{error_notice, simple_field, simple_section};
use crate::ui::components::inspector_shell::InspectorShell;
use crate::ui::inspector::coordinator::{InspectorMode, InspectorTarget};
use crate::ui::layout;
use crate::{IdentityKeyStorage, InspectorIdentityMethod, SavedIdentity, Shellumi, TextInput};
use gpui::{
    div, prelude::*, px, Context, Div, Entity, FontWeight, IntoElement, ParentElement, Stateful,
    Styled, Window,
};
use shellumi_ui::components::action_icon::ActionIcon;

fn selected_ssh_key_path(paths: &[std::path::PathBuf]) -> Result<Option<String>, &'static str> {
    match paths {
        [] => Ok(None),
        [path] => path
            .to_str()
            .filter(|text| !text.is_empty() && text.trim() == *text && !text.contains(['\r', '\n']))
            .map(|text| Some(text.to_owned()))
            .ok_or("This key path cannot be represented as a single line of text."),
        _ => Err("Choose one SSH private key file."),
    }
}

#[derive(Clone, Copy)]
pub(super) enum InspectorKeyPathOwner {
    Identity,
    Host,
    GroupSshIdentity,
}

impl Shellumi {
    /// Only the visible, key-capable editor owns this path field.
    fn inspector_key_path(&self, owner: InspectorKeyPathOwner) -> Option<&Entity<TextInput>> {
        let inspector = self.inspector_coordinator.active()?;
        if inspector.vault_id != self.active_vault_id
            || !matches!(inspector.mode, InspectorMode::Create | InspectorMode::Edit)
            || self.inspector_coordinator.is_guard_active()
            || self.inspector_coordinator.is_saving()
        {
            return None;
        }
        match (owner, &inspector.target) {
            (InspectorKeyPathOwner::Identity, InspectorTarget::Identity(id)) => {
                let draft = self
                    .identity_modal
                    .as_ref()
                    .filter(|draft| draft.editing_id == *id)?;
                let is_key = draft.method == Some(InspectorIdentityMethod::Key)
                    || (draft.method.is_none()
                        && id.is_some_and(|id| {
                            self.identities.iter().any(|item| {
                                item.id == id
                                    && !item.is_imported_ssh_key()
                                    && matches!(
                                        item.auth_method,
                                        shellumi_core::AuthMethod::PublicKey { .. }
                                            | shellumi_core::AuthMethod::Certificate { .. }
                                    )
                            })
                        }));
                is_key.then_some(&draft.key_path)
            }
            (InspectorKeyPathOwner::Host, InspectorTarget::Host(id)) => self
                .form
                .as_ref()
                .filter(|form| {
                    form.id == *id
                        && form.auth_source_kind == crate::HostAuthSourceKind::EnterCredentials
                        && form.credential_kind == shellumi_core::CredentialKind::SshKey
                })
                .map(|form| &form.auth_key_path),
            (InspectorKeyPathOwner::GroupSshIdentity, InspectorTarget::Group(_)) => {
                let (windows, draft) = self.group_inspector.as_ref()?.inline_identity.as_ref()?;
                (!windows).then_some(&draft.key_path)
            }
            _ => None,
        }
    }

    pub(super) fn render_inspector_key_path(
        &self,
        id: &'static str,
        label: &'static str,
        required: bool,
        owner: InspectorKeyPathOwner,
        field: &Entity<TextInput>,
        cx: &mut Context<Self>,
    ) -> Div {
        let enabled = self
            .inspector_key_path(owner)
            .is_some_and(|active| active == field);
        let action = if enabled {
            let field = field.clone();
            AppButton::control(id, ButtonVariant::Ghost, ButtonSize::Sm, false)
                .size(px(20.0))
                .px_0()
                .tooltip(|_, cx| {
                    cx.new(|_| {
                        shellumi_ui::components::button::AppTooltip(
                            "Browse for a private key".into(),
                        )
                    })
                    .into()
                })
                .on_mouse_down(gpui::MouseButton::Left, |_, _, cx| cx.stop_propagation())
                .on_click(cx.listener(move |app, _, _, cx| {
                    app.browse_inspector_key_path(owner, &field, cx);
                }))
                .child(ActionIcon::Folder.render())
                .into_any_element()
        } else {
            div()
                .size(px(20.0))
                .flex()
                .items_center()
                .justify_center()
                .text_color(rgb(MacTheme::TEXT_TERTIARY))
                .child(ActionIcon::Folder.render())
                .into_any_element()
        };
        let row = crate::ui::components::form::input_trailing_action(field.clone(), action);
        if required {
            crate::ui::components::form::required_field(label, row)
        } else {
            simple_field(label, row)
        }
    }

    fn browse_inspector_key_path(
        &mut self,
        owner: InspectorKeyPathOwner,
        field: &Entity<TextInput>,
        cx: &mut Context<Self>,
    ) {
        let Some(inspector) = self.inspector_coordinator.active() else {
            return;
        };
        if self.inspector_key_path(owner) != Some(field) {
            return;
        }
        let scope = self.current_vault_scope();
        let generation = inspector.generation;
        let field = field.clone();
        let previous = field.read(cx).value().to_owned();
        let receiver = cx.prompt_for_paths(gpui::PathPromptOptions {
            files: true,
            directories: false,
            multiple: false,
            prompt: Some("Choose SSH private key".into()),
        });
        tracing::debug!("Opened inspector SSH private key path picker");
        cx.spawn(async move |app, cx| {
            let result = match receiver.await {
                Ok(Ok(Some(paths))) => match selected_ssh_key_path(&paths) {
                    Ok(Some(path)) => Ok(path),
                    Ok(None) => return,
                    Err(message) => Err(message),
                },
                Ok(Ok(None)) => return,
                Ok(Err(_)) | Err(_) => {
                    Err("Could not open the key picker. Enter the path manually.")
                }
            };
            let _ = app.update(cx, |app, cx| {
                let still_current = app.current_vault_scope() == scope
                    && app
                        .inspector_coordinator
                        .active()
                        .is_some_and(|state| state.generation == generation)
                    && app.inspector_key_path(owner) == Some(&field)
                    && field.read(cx).value() == previous;
                if !still_current {
                    tracing::debug!("Discarded an SSH key picker result for a superseded draft");
                    return;
                }
                match result {
                    Ok(path) => {
                        field.update(cx, |input, cx| input.set_value(&path, cx));
                        tracing::debug!("Updated inspector SSH private key path");
                    }
                    Err(message) => {
                        tracing::warn!("Inspector SSH key path picker failed");
                        app.desktop.message = Some(message.to_string());
                        cx.notify();
                    }
                }
            });
        })
        .detach();
    }

    /// Render the unified Identity Inspector for viewing or editing an SSH identity.
    pub(crate) fn render_identity_inspector(
        &mut self,
        identity_id: Option<i64>,
        mode: InspectorMode,
        cx: &mut Context<Self>,
    ) -> Div {
        match mode {
            InspectorMode::View => self.render_identity_view_inspector(identity_id, cx),
            InspectorMode::Edit | InspectorMode::Create => {
                self.render_identity_edit_inspector(identity_id, mode == InspectorMode::Create, cx)
            }
        }
    }

    /// Render identity inspector in View mode.
    fn render_identity_view_inspector(
        &mut self,
        identity_id: Option<i64>,
        cx: &mut Context<Self>,
    ) -> Div {
        let identity = identity_id.and_then(|id| self.identities.iter().find(|i| i.id == id));

        let Some(identity) = identity else {
            return InspectorShell::new(
                div().p_3().child("Identity not found"),
                div()
                    .p_3()
                    .child("The selected identity does not exist or was deleted."),
                None::<Div>,
                self.active_inspector_width(),
            );
        };

        let id_val = identity.id;
        let id_name = identity.name.clone();
        let username_str = identity.username.clone();
        let imported = identity.is_imported_ssh_key();
        let key_path_str = if imported {
            "Encrypted in the personal vault".into()
        } else {
            identity
                .key_path
                .clone()
                .unwrap_or_else(|| "No linked key file".into())
        };
        let kind = identity.ssh_key_storage_label().map_or_else(
            || identity.auth_method.to_string(),
            |storage| format!("SSH key · {storage}"),
        );
        let credential_status = if imported {
            "Encrypted key in personal vault"
        } else if identity.password_secret_ref.as_deref()
            == Some(shellumi_storage::VAULT_IDENTITY_PASSWORD_MARKER)
        {
            "Password saved in this encrypted vault"
        } else if identity.password_secret_ref.is_some() {
            "Old device password is not used. Edit and re-enter the password."
        } else if identity.key_path.is_some() {
            "Key file linked on this device"
        } else if identity.ssh_key_storage_label() == Some("File") {
            "Key file not linked on this device"
        } else if matches!(&identity.auth_method, shellumi_core::AuthMethod::Agent) {
            "Uses your SSH agent"
        } else {
            "No stored password or private key"
        };
        let tags_str = if identity.tags.is_empty() {
            "—".into()
        } else {
            identity.tags.join(", ")
        };

        let badge = div()
            .px_2()
            .py_0p5()
            .rounded_md()
            .bg(rgb(MacTheme::BADGE_NAVY))
            .text_xs()
            .font_weight(FontWeight::SEMIBOLD)
            .text_color(rgb(MacTheme::ACCENT_BLUE))
            .child(if imported {
                "Vault SSH key"
            } else {
                identity.auth_method.as_str()
            });

        let close_btn = InspectorShell::close_button(
            "close-identity-inspector-btn",
            false,
            |app, _, _, cx| {
                app.inspector_close(cx);
            },
            cx,
        );

        let header = InspectorShell::header(
            id_name.clone(),
            Some(format!("User: {}", username_str)),
            Some(badge.into_any_element()),
            None,
            Some(close_btn),
        );

        let mut body = div().flex().flex_col().gap_3();

        // Action buttons
        let mut actions_row = div().flex().flex_wrap().gap_2();
        if !imported {
            actions_row = actions_row.child(
                AppButton::with_icon(
                    "identity-view-edit-btn",
                    "Edit",
                    ButtonVariant::Secondary,
                    ActionIcon::Edit,
                )
                .on_click(cx.listener(move |app, _, _, cx| {
                    app.open_identity_inspector_mode(Some(id_val), InspectorMode::Edit, cx);
                })),
            );
        }
        let delete =
            InspectorShell::trash("identity-view-delete-btn", "Delete identity").on_click({
                let id_name_del = id_name.clone();
                cx.listener(move |app, _, _, cx| {
                    app.delete_confirm =
                        Some(crate::DeleteTarget::Identity(id_val, id_name_del.clone()));
                    cx.notify();
                })
            });

        // Details section
        let mut details_items = div().flex().flex_col().gap_1();
        details_items = details_items
            .child(self.render_detail_row("Identity Name", id_name))
            .child(self.render_detail_row("Default Username", username_str))
            .child(self.render_detail_row("Method", kind))
            .child(self.render_detail_row("Credential", credential_status.to_owned()))
            .when(identity.key_path.is_some() || imported, |rows| {
                rows.child(self.render_detail_row("Key storage", key_path_str))
            })
            .child(self.render_detail_row("Tags", tags_str));
        body = body.child(simple_section("Sign-in details", details_items));
        if let Some(storage) = identity.ssh_key_storage_label() {
            let label = if imported {
                "Link to key file"
            } else {
                "Convert to Vault key"
            };
            let mut storage_action = div().flex().flex_col().items_start().gap_2();
            if imported || identity.can_link_ssh_key_file() {
                storage_action = storage_action.child(
                    AppButton::with_icon_sized(
                        "identity-change-key-storage",
                        label,
                        ButtonVariant::Secondary,
                        ButtonSize::Sm,
                        ActionIcon::Refresh,
                    )
                    .on_click(cx.listener(move |app, _, _, cx| {
                        app.open_key_storage_conversion(id_val, cx);
                    })),
                );
            } else {
                storage_action = storage_action
                    .child(AppButton::disabled(label, ButtonSize::Sm))
                    .child(caption(if identity.key_path.as_deref().is_none_or(|path| path.trim().is_empty()) {
                        "Link the private key file on this device before converting it."
                    } else {
                        "This identity also uses a password or certificate. Vault key conversion requires a standalone SSH key."
                    }));
            }
            if storage == "File" && identity.can_link_ssh_key_file() {
                storage_action = storage_action.child(caption("Copies the key into your encrypted personal vault. The original file stays in place."));
            }
            body = body.child(simple_section("Change key storage", storage_action));
        }

        InspectorShell::new(
            header,
            body,
            Some(InspectorShell::footer(
                actions_row,
                None::<Div>,
                Some(delete.into_any_element()),
            )),
            self.active_inspector_width(),
        )
    }

    /// Render identity inspector in Edit or Create mode.
    fn render_identity_edit_inspector(
        &mut self,
        _identity_id: Option<i64>,
        is_create: bool,
        cx: &mut Context<Self>,
    ) -> Div {
        let Some(modal) = &self.identity_modal else {
            return InspectorShell::new(
                div().p_3().child("Identity form not initialized"),
                div().p_3().child("Draft state is missing."),
                None::<Div>,
                self.active_inspector_width(),
            );
        };

        let title = if modal.move_key {
            "Change key storage"
        } else if is_create {
            "New Identity"
        } else {
            "Edit Identity"
        };

        let back_btn = InspectorShell::close_button(
            "close-identity-edit-inspector-btn",
            true,
            |app, _, _, cx| {
                app.inspector_back(cx);
            },
            cx,
        );

        let header = InspectorShell::header(
            title,
            Some("Reusable sign-in settings"),
            None,
            None,
            Some(back_btn),
        );

        let mut form_body = div().flex().flex_col().gap_3();

        if !modal.move_key {
            form_body = form_body
                .child(crate::ui::components::form::required_field(
                    "Identity Name",
                    modal.name.clone(),
                ))
                .child(crate::ui::components::form::required_field(
                    "Username",
                    modal.username.clone(),
                ));
        } else {
            form_body = form_body.child(caption(modal.name.read(cx).value().to_owned()));
        }
        if is_create {
            form_body = form_body.child(simple_field(
                "Credential type",
                super::choices::compact_choices(
                    "inspector-identity-methods",
                    [
                        (InspectorIdentityMethod::Password, "Password"),
                        (InspectorIdentityMethod::Key, "SSH key"),
                        (InspectorIdentityMethod::Agent, "Agent"),
                    ],
                    modal.method,
                    cx,
                    |app, method, cx| {
                        if app.inspector_coordinator.is_saving() {
                            return;
                        }
                        if let Some(draft) = app
                            .identity_modal
                            .as_mut()
                            .filter(|draft| draft.editing_id.is_none())
                        {
                            if draft.method != Some(method) {
                                draft.method = Some(method);
                                draft.key_storage = IdentityKeyStorage::File;
                                draft
                                    .password
                                    .update(cx, |input, cx| input.set_value("", cx));
                                draft
                                    .passphrase
                                    .update(cx, |input, cx| input.set_value("", cx));
                                draft.error = None;
                                app.reset_identity_key_review();
                                if method == InspectorIdentityMethod::Key {
                                    app.scan_local_keys(cx);
                                }
                                app.reconcile_identity_draft_dirty(None, cx);
                                cx.notify();
                            }
                        }
                    },
                ),
            ));
        }
        let existing = modal
            .editing_id
            .and_then(|id| self.identities.iter().find(|identity| identity.id == id));
        let method = modal.method.or_else(|| {
            existing.and_then(|identity| match identity.auth_method {
                shellumi_core::AuthMethod::Password => Some(InspectorIdentityMethod::Password),
                shellumi_core::AuthMethod::PublicKey { .. }
                | shellumi_core::AuthMethod::Certificate { .. } => {
                    Some(InspectorIdentityMethod::Key)
                }
                shellumi_core::AuthMethod::Agent => Some(InspectorIdentityMethod::Agent),
                shellumi_core::AuthMethod::Interactive => None,
            })
        });
        if let Some(identity) = existing.filter(|_| !modal.move_key) {
            form_body = form_body.child(caption(format!(
                "Credential type: {}. Create a new identity to use a different method.",
                identity.auth_method
            )));
        }
        match method {
            Some(InspectorIdentityMethod::Password) => {
                form_body = form_body
                    .child(simple_field(
                        if is_create {
                            "Password"
                        } else {
                            "Replace password (optional)"
                        },
                        modal.password.clone(),
                    ))
                    .child(caption(if is_create {
                        "New passwords are saved in the active encrypted vault."
                    } else {
                        "A blank password keeps the saved credential."
                    }));
            }
            Some(InspectorIdentityMethod::Key) => {
                let vault = modal.key_storage == IdentityKeyStorage::Vault;
                if is_create {
                    form_body = form_body.child(simple_field(
                        "Store private key in",
                        super::choices::compact_choices(
                            "inspector-identity-key-storage",
                            [
                                (IdentityKeyStorage::File, "File"),
                                (IdentityKeyStorage::Vault, "Vault"),
                            ],
                            Some(modal.key_storage),
                            cx,
                            |app, mode, cx| {
                                if app.inspector_coordinator.is_saving() {
                                    return;
                                }
                                if let Some(draft) = app.identity_modal.as_mut() {
                                    draft.key_storage = mode;
                                    draft.error = None;
                                    if mode == IdentityKeyStorage::Vault {
                                        draft
                                            .passphrase
                                            .update(cx, |input, cx| input.set_value("", cx));
                                    }
                                }
                                app.reconcile_identity_draft_dirty(None, cx);
                                cx.notify();
                            },
                        ),
                    ));
                }
                if modal.move_key && vault {
                    form_body = form_body.child(caption(
                        "Shellumi copies the linked key into the vault. The original file stays where it is. Existing host and group links are kept.",
                    ));
                } else {
                    form_body = form_body.child(self.render_inspector_key_path(
                        "browse-identity-private-key",
                        "SSH private key path",
                        true,
                        InspectorKeyPathOwner::Identity,
                        &modal.key_path,
                        cx,
                    ));
                }
                if modal.move_key && !vault {
                    form_body = form_body.child(caption(
                        "Choose an existing copy of this same private key. This removes the key from the current vault, not from older backups. Host and group links are kept.",
                    ));
                } else if vault {
                    form_body = form_body.child(caption(
                        "Vault: encrypts the key and syncs it with the personal vault when Google Drive sync is enabled.",
                    ));
                } else {
                    form_body = form_body
                        .children(self.render_identity_key_review(cx))
                        .child(simple_field("Key passphrase (optional)", modal.passphrase.clone()))
                        .child(caption("File: links to this device’s key file. The private key isn’t copied, backed up by Shellumi, or synced."));
                }
            }
            Some(InspectorIdentityMethod::Agent) => {
                form_body = form_body.child(caption(
                    "Use your SSH agent. No password or key file is stored.",
                ));
            }
            None => {}
        }
        if !modal.move_key {
            form_body = form_body.child(simple_field("Tags (optional)", modal.tags.clone()));
        }

        let mut footer = InspectorShell::footer_surface().flex().flex_col().gap_2();

        if let Some(ref err) = modal.error {
            footer = footer.child(error_notice(err.clone()));
        }

        let buttons_row = div()
            .flex()
            .items_center()
            .justify_end()
            .gap_2()
            .child(
                AppButton::with_icon(
                    "identity-inspector-cancel-btn",
                    "Cancel",
                    ButtonVariant::Ghost,
                    ActionIcon::Close,
                )
                .on_click(cx.listener(|app, _, _, cx| {
                    app.inspector_back(cx);
                })),
            )
            .child(
                AppButton::with_icon(
                    "identity-inspector-save-btn",
                    if modal.move_key {
                        "Change storage"
                    } else if is_create {
                        "Create"
                    } else {
                        "Save"
                    },
                    ButtonVariant::Primary,
                    ActionIcon::Save,
                )
                .on_click(cx.listener(|app, _, _, cx| {
                    app.save_identity_modal(cx);
                })),
            );

        footer = footer.child(buttons_row);

        InspectorShell::new(
            header,
            form_body,
            Some(footer),
            self.active_inspector_width(),
        )
    }

    fn open_key_storage_conversion(&mut self, id: i64, cx: &mut Context<Self>) {
        if self.inspector_coordinator.is_saving() || self.inspector_coordinator.is_guard_active() {
            return;
        }
        let Some(identity) = self.identities.iter().find(|identity| identity.id == id) else {
            return;
        };
        let imported = identity.is_imported_ssh_key();
        if !imported && !identity.can_link_ssh_key_file() {
            tracing::debug!("SSH key storage conversion unavailable for selected identity");
            return;
        }
        if !self.inspector_coordinator.open(
            self.active_vault_id.clone(),
            InspectorTarget::Identity(Some(id)),
            InspectorMode::Edit,
            None,
        ) {
            return;
        }
        self.open_identity_modal(Some(id), cx);
        if let Some(draft) = self.identity_modal.as_mut() {
            draft.method = Some(InspectorIdentityMethod::Key);
            draft.move_key = true;
            draft.key_storage = if imported {
                IdentityKeyStorage::File
            } else {
                IdentityKeyStorage::Vault
            };
        }
        self.reconcile_identity_draft_dirty(None, cx);
        cx.notify();
    }

    /// Open identity inspector in a specific mode.
    pub(crate) fn open_identity_inspector_mode(
        &mut self,
        identity_id: Option<i64>,
        mode: InspectorMode,
        cx: &mut Context<Self>,
    ) {
        let mode = if identity_id.is_some_and(|id| {
            self.identities
                .iter()
                .any(|identity| identity.id == id && identity.is_imported_ssh_key())
        }) {
            InspectorMode::View
        } else {
            mode
        };
        let vault_id = self.active_vault_id.clone();
        let target = InspectorTarget::Identity(identity_id);
        if self
            .inspector_coordinator
            .open(vault_id, target, mode, None)
        {
            self.selected_host_id = None;
            if mode == InspectorMode::View {
                self.identity_modal = None;
            } else {
                if mode == InspectorMode::Create {
                    self.reset_identity_key_review();
                }
                self.open_identity_modal(identity_id, cx);
            }
            self.invalidate_layout();
        }
        cx.notify();
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ui::inspector::coordinator::{InspectorCoordinator, NavigationRequest};

    #[test]
    fn native_picker_retains_only_a_single_representable_path() {
        use std::path::PathBuf;

        // This file need not exist. Browse records a path only.
        let valid = PathBuf::from("shellumi fixture key");
        assert_eq!(selected_ssh_key_path(&[]), Ok(None));
        assert_eq!(
            selected_ssh_key_path(std::slice::from_ref(&valid)),
            Ok(Some("shellumi fixture key".to_string()))
        );
        assert!(selected_ssh_key_path(&[valid.clone(), valid]).is_err());
        assert!(selected_ssh_key_path(&[PathBuf::from("not\na single line")]).is_err());
    }

    #[test]
    fn test_identity_team_provider_create_view_edit_save_cancel_lifecycle() {
        let mut coord = InspectorCoordinator::new();
        let vault = "vault-main".to_string();

        // 1. Create -> Save -> View -> Edit -> Dirty Cancel Guard -> Discard -> Close
        assert!(coord.open(
            vault.clone(),
            InspectorTarget::Identity(None),
            InspectorMode::Create,
            None
        ));
        assert_eq!(coord.active().unwrap().mode, InspectorMode::Create);
        let gen1 = coord.start_save().expect("first save should start");
        assert!(coord.complete_save(&vault, gen1, InspectorTarget::Identity(Some(7))));
        assert_eq!(coord.active().unwrap().mode, InspectorMode::View);
        assert_eq!(
            coord.active().unwrap().target,
            InspectorTarget::Identity(Some(7))
        );

        assert!(coord.open(
            vault.clone(),
            InspectorTarget::Identity(Some(7)),
            InspectorMode::Edit,
            None
        ));
        coord.set_dirty(true);
        assert!(!coord.request_navigation(NavigationRequest::CloseInspector));
        assert!(coord.is_guard_active());
        coord.confirm_discard();
        assert!(!coord.is_open());

        // 2. TeamMember & Provider targets replace cleanly through the single coordinator
        assert!(coord.open(
            vault.clone(),
            InspectorTarget::TeamMember(Some("member-1".into())),
            InspectorMode::View,
            None
        ));
        assert!(coord.open(
            vault,
            InspectorTarget::Provider(None),
            InspectorMode::Create,
            None
        ));
        assert_eq!(
            coord.active().unwrap().target,
            InspectorTarget::Provider(None)
        );
    }
}
