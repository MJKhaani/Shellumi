#![allow(dead_code)]
//! Identity inspector rendering and actions for View, Edit, and Create modes.

use crate::theme::{
    accent_blue, caption, danger, rgb, subheader, surface, text_primary, text_secondary, MacTheme,
};
use crate::ui::components::button::{AppButton, ButtonVariant};
use crate::ui::components::form::{error_notice, simple_field, simple_section};
use crate::ui::components::inspector_shell::InspectorShell;
use crate::ui::inspector::coordinator::{InspectorMode, InspectorTarget};
use crate::ui::layout;
use crate::{InspectorIdentityMethod, SavedIdentity, Shellumi};
use gpui::{
    div, prelude::*, px, Context, Div, FontWeight, IntoElement, ParentElement, Stateful, Styled,
    Window,
};

impl Shellumi {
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
        let kind = identity.auth_method.to_string();
        let credential_status = if imported {
            "Encrypted key in personal vault"
        } else if identity.password_secret_ref.is_some() {
            "Password saved in the system credential store"
        } else if identity.key_path.is_some() {
            "Key file linked on this device"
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

        let edit_btn = div()
            .id("inspector-edit-identity-btn")
            .px_2p5()
            .py_1()
            .rounded_md()
            .bg(surface())
            .border_1()
            .border_color(rgb(MacTheme::BORDER))
            .text_xs()
            .font_weight(FontWeight::MEDIUM)
            .text_color(text_primary())
            .cursor_pointer()
            .hover(|s| s.bg(rgb(MacTheme::SURFACE_HOVER)))
            .on_click(cx.listener(move |app, _, _, cx| {
                app.open_identity_inspector_mode(Some(id_val), InspectorMode::Edit, cx);
            }))
            .child("Edit");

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
            (!imported).then(|| edit_btn.into_any_element()),
            Some(close_btn),
        );

        let mut body = div().flex().flex_col().gap_4();

        // Action buttons
        let mut actions_row = div().flex().gap_2();
        if !imported {
            actions_row = actions_row.child(
                AppButton::new("identity-view-edit-btn", "Edit", ButtonVariant::Secondary)
                    .on_click(cx.listener(move |app, _, _, cx| {
                        app.open_identity_inspector_mode(Some(id_val), InspectorMode::Edit, cx);
                    })),
            );
        }
        let actions_row = actions_row.child(
            AppButton::new(
                "identity-view-delete-btn",
                "Delete Identity",
                ButtonVariant::Danger,
            )
            .on_click({
                let id_name_del = id_name.clone();
                cx.listener(move |app, _, _, cx| {
                    app.delete_confirm =
                        Some(crate::DeleteTarget::Identity(id_val, id_name_del.clone()));
                    cx.notify();
                })
            }),
        );
        body = body.child(actions_row);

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

        InspectorShell::new(header, body, None::<Div>, self.active_inspector_width())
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

        let title = if is_create {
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

        if is_create {
            form_body = form_body.children(self.render_identity_key_review(cx));
        }

        form_body = form_body
            .child(crate::ui::components::form::required_field(
                "Identity Name",
                modal.name.clone(),
            ))
            .child(crate::ui::components::form::required_field(
                "Username",
                modal.username.clone(),
            ));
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
                                draft
                                    .password
                                    .update(cx, |input, cx| input.set_value("", cx));
                                draft
                                    .passphrase
                                    .update(cx, |input, cx| input.set_value("", cx));
                                draft.error = None;
                                app.inspector_mark_dirty(cx);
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
        if let Some(identity) = existing {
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
                        "The password is saved in this device’s system credential store."
                    } else {
                        "A blank password keeps the saved credential."
                    }));
            }
            Some(InspectorIdentityMethod::Key) => {
                form_body = form_body
                    .child(crate::ui::components::form::required_field("SSH private key path", modal.key_path.clone()))
                    .child(simple_field("Key passphrase (optional)", modal.passphrase.clone()))
                    .child(caption("Shellumi links to the key file on this device. A blank passphrase keeps any saved one."));
            }
            Some(InspectorIdentityMethod::Agent) => {
                form_body = form_body.child(caption(
                    "Use your SSH agent. No password or key file is stored.",
                ));
            }
            None => {}
        }
        form_body = form_body.child(simple_field("Tags (optional)", modal.tags.clone()));

        let mut footer = div()
            .p_3()
            .border_t_1()
            .border_color(rgb(MacTheme::BORDER))
            .bg(surface())
            .flex()
            .flex_col()
            .gap_2();

        if let Some(ref err) = modal.error {
            footer = footer.child(error_notice(err.clone()));
        }

        let buttons_row = div()
            .flex()
            .items_center()
            .justify_end()
            .gap_2()
            .child(
                AppButton::new(
                    "identity-inspector-cancel-btn",
                    "Cancel",
                    ButtonVariant::Ghost,
                )
                .on_click(cx.listener(|app, _, _, cx| {
                    app.inspector_back(cx);
                })),
            )
            .child(
                AppButton::new(
                    "identity-inspector-save-btn",
                    if is_create { "Create" } else { "Save" },
                    ButtonVariant::Primary,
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
                if mode == InspectorMode::Create {
                    if let Some(draft) = self.identity_modal.as_mut() {
                        draft.method = Some(InspectorIdentityMethod::Password);
                    }
                }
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
