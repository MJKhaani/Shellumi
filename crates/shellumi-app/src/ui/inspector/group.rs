#![allow(dead_code)]
//! Group inspector rendering and actions for View, Edit, and Create modes.

use crate::theme::{
    accent_blue, caption, danger, rgb, subheader, surface, text_primary, text_secondary, MacTheme,
};
use crate::ui::components::button::{AppButton, ButtonVariant};
use crate::ui::components::form::{inline_notice, simple_field, simple_section};
use crate::ui::components::inspector_shell::InspectorShell;
use crate::ui::icon::{Icon, IconName};
use crate::ui::inspector::coordinator::{InspectorMode, InspectorTarget};
use crate::ui::layout;
use crate::{SavedHost, Shellumi};
use gpui::{
    div, prelude::*, px, Context, Div, FontWeight, IntoElement, ParentElement, Stateful, Styled,
    Window,
};
use shellumi_ui::components::action_icon::ActionIcon;

impl Shellumi {
    /// Render the unified Group Inspector for viewing or editing a group.
    pub(crate) fn render_group_inspector(
        &mut self,
        group_name: Option<String>,
        mode: InspectorMode,
        cx: &mut Context<Self>,
    ) -> Div {
        match mode {
            InspectorMode::View => self.render_group_view_inspector(group_name, cx),
            InspectorMode::Edit | InspectorMode::Create => {
                self.render_group_edit_inspector(group_name, mode == InspectorMode::Create, cx)
            }
        }
    }

    /// Render group inspector in View mode.
    fn render_group_view_inspector(
        &mut self,
        group_name: Option<String>,
        cx: &mut Context<Self>,
    ) -> Div {
        let name_str = group_name.unwrap_or_default();
        let existing = self.desktop.groups.iter().find(|g| g.name == name_str);

        let default_user = existing
            .and_then(|g| g.default_username.clone())
            .unwrap_or_else(|| "—".into());
        let default_port = existing
            .and_then(|g| g.default_port)
            .map(|p| p.get().to_string())
            .unwrap_or_else(|| "22 (Default)".into());
        let identity_id = existing.and_then(|g| g.identity_id);

        let identity_name = if let Some(id) = identity_id {
            self.identities
                .iter()
                .find(|i| i.id == id)
                .map(|i| i.name.clone())
                .unwrap_or_else(|| format!("Identity #{}", id))
        } else {
            "— (None)".into()
        };

        let parent_name = existing.and_then(|g| g.parent_group.clone());
        let windows_identity_name = existing
            .and_then(|g| g.windows_identity_id)
            .map(|id| {
                self.identities
                    .iter()
                    .find(|identity| identity.id == id)
                    .map(|identity| identity.name.clone())
                    .unwrap_or_else(|| format!("Missing identity #{id}"))
            })
            .unwrap_or_else(|| "Inherit / ask on connect".into());
        let child_groups: Vec<String> = self
            .desktop
            .groups
            .iter()
            .filter(|group| group.parent_group.as_deref() == Some(name_str.as_str()))
            .map(|group| group.name.clone())
            .collect();

        let hosts = match &self.hosts {
            crate::HostState::Loaded(hosts) => hosts.as_slice(),
            _ => &[],
        };

        let group_tree = crate::hosts_view::GroupTree::new(&self.desktop.groups);
        let scope = group_tree.subtree(&name_str);
        let member_hosts =
            crate::hosts_view::visible_inventory_hosts(hosts, Some(&scope), None, "");
        let member_count = member_hosts.len();
        // Bulk connection stays direct and never opens individual WinRM prompts.
        let hosts_to_connect: Vec<SavedHost> = member_hosts
            .iter()
            .copied()
            .filter(|host| {
                host.group_name.as_deref() == Some(name_str.as_str())
                    && host.protocol() != crate::ConnectionProtocol::WinRm
            })
            .cloned()
            .collect();
        let name_for_edit = name_str.clone();
        let name_for_delete = name_str.clone();

        let badge = div()
            .px_2()
            .py_0p5()
            .rounded_md()
            .bg(rgb(MacTheme::SURFACE_ACTIVE))
            .text_xs()
            .font_weight(FontWeight::SEMIBOLD)
            .text_color(text_primary())
            .child("Group");

        let edit_btn = AppButton::with_icon(
            "inspector-edit-group-btn",
            "Edit",
            ButtonVariant::Secondary,
            ActionIcon::Edit,
        )
        .on_click(cx.listener(move |app, _, _, cx| {
            app.open_group_inspector_mode(&name_for_edit, InspectorMode::Edit, cx);
        }));

        let close_btn = InspectorShell::close_button(
            "close-group-inspector-btn",
            false,
            |app, _, _, cx| {
                app.inspector_close(cx);
            },
            cx,
        );

        let header = InspectorShell::header(
            name_str.clone(),
            Some(format!(
                "{} member host{}",
                member_count,
                if member_count == 1 { "" } else { "s" }
            )),
            Some(badge.into_any_element()),
            None,
            Some(close_btn),
        );

        let mut body = div().flex().flex_col().gap_3();

        let mut actions = div().flex().flex_wrap().gap_1p5().child(edit_btn);
        if !hosts_to_connect.is_empty() {
            actions = actions.child(
                AppButton::with_icon(
                    "group-connect-all-btn",
                    "Connect Direct Hosts",
                    ButtonVariant::Secondary,
                    ActionIcon::Play,
                )
                .on_click(cx.listener(move |app, _, window, cx| {
                    for host in &hosts_to_connect {
                        app.connect(host, window, cx);
                    }
                })),
            );
        }
        actions = actions.child(
            AppButton::with_icon(
                "group-collaborate-btn",
                "Collaborate",
                ButtonVariant::Secondary,
                ActionIcon::People,
            )
            .on_click(cx.listener(|app, _, _, cx| app.open_invite_modal(cx))),
        );

        let open_group = AppButton::with_icon(
            "group-show-hosts-btn",
            "Open group",
            ButtonVariant::Primary,
            ActionIcon::Folder,
        )
        .on_click(cx.listener({
            let group = name_str.clone();
            move |app, _, _, cx| app.browse_host_group(&group, cx)
        }));

        // Group inheritance and defaults section
        let mut defaults_items = div().flex().flex_col().gap_1();
        defaults_items = defaults_items
            .child(self.render_detail_row("Group Name", name_str.clone()))
            .child(self.render_detail_row("Default Username", default_user))
            .child(self.render_detail_row("Default Port", default_port))
            .child(self.render_detail_row(
                "Parent Group",
                parent_name.clone().unwrap_or_else(|| "Root".into()),
            ))
            .child(self.render_detail_row("Linux / SSH Identity", identity_name))
            .child(self.render_detail_row("Windows / RDP Identity", windows_identity_name));
        body = body.child(simple_section(
            "Default Connection Settings",
            defaults_items,
        ));

        let mut children = div().flex().flex_col().gap_2();
        for (index, child) in child_groups.into_iter().enumerate() {
            children = children.child(
                AppButton::with_icon(
                    ("group-child", index),
                    child.clone(),
                    ButtonVariant::Secondary,
                    ActionIcon::Folder,
                )
                .on_click(cx.listener(move |app, _, _, cx| {
                    app.inspector_select_group(&child, cx);
                })),
            );
        }
        let parent = name_str.clone();
        children = children.child(
            AppButton::with_icon(
                "group-new-child",
                "New child group",
                ButtonVariant::Secondary,
                ActionIcon::Add,
            )
            .on_click(cx.listener(move |app, _, _, cx| {
                app.inspector_new_child_group(&parent, cx);
            })),
        );
        body = body.child(simple_section("Child Groups", children));

        // Member hosts section
        let mut member_items = div().flex().flex_col().gap_1();

        if member_hosts.is_empty() {
            member_items = member_items.child(
                div()
                    .text_xs()
                    .text_color(text_secondary())
                    .p_2()
                    .child("No saved hosts in this group or its subgroups."),
            );
        } else {
            let mut host_list = div()
                .id("group-member-hosts-list")
                .flex()
                .flex_col()
                .gap_1()
                .max_h(px(240.0))
                .overflow_y_scroll();

            for (idx, host) in member_hosts.into_iter().enumerate() {
                let h_id = host.id;
                let h_name = host.name.clone();
                let subgroup = host
                    .group_name
                    .as_ref()
                    .filter(|group| group.as_str() != name_str.as_str());
                let proto_icon = match host.protocol() {
                    crate::ConnectionProtocol::Ssh => IconName::Ssh,
                    crate::ConnectionProtocol::WinRm => IconName::Terminal,
                    crate::ConnectionProtocol::Rdp => IconName::Rdp,
                    crate::ConnectionProtocol::Vnc => IconName::Vnc,
                    crate::ConnectionProtocol::Mosh => IconName::Mosh,
                    crate::ConnectionProtocol::Serial => IconName::Serial,
                    crate::ConnectionProtocol::Telnet => IconName::Terminal,
                    crate::ConnectionProtocol::Local => IconName::LocalTerminal,
                };

                host_list = host_list.child(
                    div()
                        .id(("group-member-host", idx))
                        .flex()
                        .items_center()
                        .justify_between()
                        .px_2p5()
                        .py_2()
                        .rounded_md()
                        .bg(rgb(MacTheme::INPUT_BG))
                        .border_1()
                        .border_color(rgb(MacTheme::BORDER))
                        .cursor_pointer()
                        .hover(|s| s.bg(rgb(MacTheme::SURFACE_HOVER)))
                        .on_click(cx.listener(move |app, _, _, cx| {
                            // INS-001: Selecting host from group replaces group inspector!
                            app.inspector_select_host(h_id, cx);
                        }))
                        .child(
                            div()
                                .flex()
                                .items_center()
                                .gap_2()
                                .child(Icon::new(proto_icon).size(16.0))
                                .child(
                                    div()
                                        .min_w_0()
                                        .flex()
                                        .flex_col()
                                        .child(
                                            div()
                                                .text_xs()
                                                .truncate()
                                                .font_weight(FontWeight::MEDIUM)
                                                .text_color(text_primary())
                                                .child(h_name),
                                        )
                                        .children(subgroup.map(|group| {
                                            div()
                                                .text_xs()
                                                .truncate()
                                                .text_color(text_secondary())
                                                .child(group.clone())
                                        })),
                                ),
                        )
                        .child(div().text_xs().text_color(accent_blue()).child("Inspect →")),
                );
            }
            member_items = member_items.child(host_list);
        }

        body = body.child(simple_section(
            format!("Member Hosts ({})", member_count),
            member_items,
        ));

        let delete = InspectorShell::trash("group-view-delete-btn", "Remove group").on_click(
            cx.listener(move |app, _, _, cx| {
                app.delete_confirm = Some(crate::DeleteTarget::Group(name_for_delete.clone()));
                cx.notify();
            }),
        );
        InspectorShell::new(
            header,
            body,
            Some(InspectorShell::footer(
                actions.child(open_group),
                None::<Div>,
                Some(delete.into_any_element()),
            )),
            self.active_inspector_width(),
        )
    }

    /// Render group inspector in Edit or Create mode.
    fn render_group_edit_inspector(
        &mut self,
        _group_name: Option<String>,
        is_create: bool,
        cx: &mut Context<Self>,
    ) -> Div {
        let Some(ins) = &self.group_inspector else {
            return InspectorShell::new(
                div().p_3().child("Group inspector not initialized"),
                div().p_3().child("Group draft state is missing."),
                None::<Div>,
                self.active_inspector_width(),
            );
        };

        let title = if is_create { "New Group" } else { "Edit Group" };

        let back_btn = InspectorShell::close_button(
            "close-group-edit-inspector-btn",
            true,
            |app, _, _, cx| {
                app.inspector_back(cx);
            },
            cx,
        );

        let header = InspectorShell::header(
            title,
            Some("Configure group name and inherited defaults"),
            None,
            None,
            Some(back_btn),
        );

        let mut form_body = div().flex().flex_col().gap_3();
        if let Some(limitation) = self.extended_group_sync_limitation() {
            use shellumi_ui::components::notice::{notice_card, NoticeKind};
            form_body = form_body.child(notice_card(NoticeKind::Info, None, limitation));
        }

        form_body = form_body
            .child(crate::ui::components::form::required_field(
                "Group Name",
                ins.name.clone(),
            ))
            .child(self.render_group_parent_picker(cx))
            .child(self.render_group_identity_picker(ins.identity_id, false, cx));
        form_body = form_body.child(if self.allows_local_group_links() {
            self.render_group_identity_picker(ins.windows_identity_id, true, cx)
        } else {
            caption("Windows / RDP group identities require a local vault without sync.")
        });
        form_body = form_body.child(
            crate::ui::components::form::disclosure_header(
                "inspector-group-connection-defaults",
                "Connection defaults",
                ins.advanced_defaults_open,
            )
            .on_click(cx.listener(|app, _, _, cx| {
                if let Some(group) = app.group_inspector.as_mut() {
                    group.advanced_defaults_open = !group.advanced_defaults_open;
                    cx.notify();
                }
            })),
        );
        if ins.advanced_defaults_open {
            form_body = form_body
                .child(simple_field(
                    "Default username (optional)",
                    ins.default_username.clone(),
                ))
                .child(simple_field(
                    "Default port (blank inherits)",
                    ins.default_port.clone(),
                ));
        }

        let mut footer = InspectorShell::footer_surface().flex().flex_col().gap_2();

        if let Some(ref err) = ins.error {
            footer = footer.child(crate::ui::components::error_notice(err.clone()));
        }

        let saving = self.inspector_coordinator.is_saving();
        let can_save = !saving && ins.inline_identity.is_none();
        let mut buttons_row = div().flex().items_center().justify_end().gap_2();
        if !saving {
            buttons_row = buttons_row.child(
                AppButton::with_icon(
                    "group-inspector-cancel-btn",
                    "Cancel",
                    ButtonVariant::Ghost,
                    ActionIcon::Close,
                )
                .on_click(cx.listener(|app, _, _, cx| app.inspector_back(cx))),
            );
        }
        buttons_row = buttons_row.child(if can_save {
            AppButton::with_icon(
                "group-inspector-save-btn",
                if is_create { "Create" } else { "Save" },
                ButtonVariant::Primary,
                ActionIcon::Save,
            )
            .on_click(cx.listener(|app, _, _, cx| app.save_group_inspector(cx)))
        } else {
            AppButton::with_icon(
                "group-inspector-save-btn",
                if saving {
                    "Saving…"
                } else {
                    "Finish identity first"
                },
                ButtonVariant::Secondary,
                ActionIcon::Save,
            )
        });

        footer = footer.child(buttons_row);

        InspectorShell::new(
            header,
            form_body,
            Some(footer),
            self.active_inspector_width(),
        )
    }

    fn render_group_parent_picker(&self, cx: &mut Context<Self>) -> Div {
        use shellumi_ui::components::form::{combo_box, combo_box_option, combo_box_trigger};
        let Some(ins) = &self.group_inspector else {
            return div();
        };
        let selected = ins.parent_group.read(cx).value().to_string();
        let expanded = ins.group_picker == Some("parent");
        let trigger = combo_box_trigger(
            "group-parent-trigger",
            if selected.is_empty() {
                "Root (no parent)".to_string()
            } else {
                selected.clone()
            },
            expanded,
        )
        .on_click(cx.listener(|app, _, _, cx| {
            if let Some(ins) = &mut app.group_inspector {
                ins.group_picker = if ins.group_picker == Some("parent") {
                    None
                } else {
                    Some("parent")
                };
            }
            cx.notify();
        }));
        let menu = expanded.then(|| {
            let mut menu = div().id("group-parent-options").flex().flex_col().child(
                combo_box_option("group-parent-root", "Root (no parent)", selected.is_empty())
                    .on_click(cx.listener(|app, _, _, cx| app.select_group_parent("", cx))),
            );
            for (index, group) in self.desktop.groups.iter().enumerate() {
                if group.name == ins.original_name {
                    continue;
                }
                let name = group.name.clone();
                // Do not present descendants as valid parents. Storage also
                // validates the full chain transactionally.
                let mut ancestor = group.parent_group.as_deref();
                let mut cycle = false;
                for _ in 0..64 {
                    let Some(current) = ancestor else {
                        break;
                    };
                    if current == ins.original_name {
                        cycle = true;
                        break;
                    }
                    ancestor = self
                        .desktop
                        .groups
                        .iter()
                        .find(|candidate| candidate.name == current)
                        .and_then(|candidate| candidate.parent_group.as_deref());
                }
                if cycle {
                    continue;
                }
                menu = menu.child(
                    combo_box_option(
                        ("group-parent-option", index),
                        name.clone(),
                        selected == name,
                    )
                    .on_click(cx.listener(move |app, _, _, cx| app.select_group_parent(&name, cx))),
                );
            }
            menu
        });
        simple_field("Parent Group", combo_box(trigger, menu, 260.0))
    }

    fn select_group_parent(&mut self, parent: &str, cx: &mut Context<Self>) {
        if let Some(ins) = &mut self.group_inspector {
            ins.group_picker = None;
            let input = ins.parent_group.clone();
            input.update(cx, |input, cx| input.set_value(parent, cx));
            cx.notify();
        }
    }

    /// The two identity selectors use the same shared component and only list
    /// credentials compatible with the target protocol.
    fn render_group_identity_picker(
        &self,
        selected_id: Option<i64>,
        windows: bool,
        cx: &mut Context<Self>,
    ) -> Div {
        use shellumi_ui::components::form::{combo_box, combo_box_option, combo_box_trigger};
        let key = if windows { "windows" } else { "linux" };
        let protocol = if windows {
            shellumi_core::ConnectionProtocol::Rdp
        } else {
            shellumi_core::ConnectionProtocol::Ssh
        };
        let capabilities = shellumi_core::ProtocolCapabilities::for_protocol(protocol);
        let label = if windows {
            "Windows / RDP Identity"
        } else {
            "Linux / SSH Identity"
        };
        let selected = selected_id
            .map(|id| {
                self.identities
                    .iter()
                    .find(|identity| identity.id == id)
                    .map(|identity| identity.name.clone())
                    .unwrap_or_else(|| format!("Missing identity #{id}"))
            })
            .unwrap_or_else(|| "Inherit / ask on connect".into());
        let expanded = self
            .group_inspector
            .as_ref()
            .is_some_and(|ins| ins.group_picker == Some(key));
        let trigger = combo_box_trigger(
            gpui::SharedString::from(format!("group-{key}-identity-trigger")),
            selected,
            expanded,
        )
        .on_click(cx.listener(move |app, _, _, cx| {
            if let Some(ins) = &mut app.group_inspector {
                ins.group_picker = if ins.group_picker == Some(key) {
                    None
                } else {
                    Some(key)
                };
            }
            cx.notify();
        }));
        let menu =
            expanded.then(|| {
                let mut menu = div()
                    .id(gpui::SharedString::from(format!(
                        "group-{key}-identity-options"
                    )))
                    .flex()
                    .flex_col()
                    .child(
                        combo_box_option(
                            gpui::SharedString::from(format!("group-{key}-identity-none")),
                            "Inherit / ask on connect",
                            selected_id.is_none(),
                        )
                        .on_click(cx.listener(move |app, _, _, cx| {
                            app.select_group_identity(windows, None, cx);
                        })),
                    );
                for identity in self.identities.iter().filter(|identity| {
                    capabilities.is_auth_method_compatible(&identity.auth_method)
                }) {
                    let id = identity.id;
                    menu = menu.child(
                        combo_box_option(
                            gpui::SharedString::from(format!("group-{key}-identity-{id}")),
                            identity.name.clone(),
                            selected_id == Some(id),
                        )
                        .on_click(cx.listener(move |app, _, _, cx| {
                            app.select_group_identity(windows, Some(id), cx);
                        })),
                    );
                }
                menu
            });
        let mut row = div()
            .flex()
            .flex_col()
            .gap_2()
            .child(simple_field(label, combo_box(trigger, menu, 260.0)));
        match self
            .group_inspector
            .as_ref()
            .and_then(|g| g.inline_identity.as_ref())
        {
            Some((slot, draft)) if *slot == windows => {
                let mut editor = div()
                    .flex()
                    .flex_col()
                    .gap_2()
                    .child(
                        crate::ui::components::TextField::new("Identity name", draft.name.clone())
                            .required(true),
                    )
                    .child(
                        crate::ui::components::TextField::new("Username", draft.username.clone())
                            .required(true),
                    )
                    .child(
                        crate::ui::components::PasswordField::new(
                            "Password",
                            draft.password.clone(),
                        )
                        .required(windows),
                    );
                if !windows {
                    editor = editor
                        .child(self.render_inspector_key_path(
                            "browse-group-identity-private-key",
                            "Private key path (alternative to password)",
                            false,
                            super::identity::InspectorKeyPathOwner::GroupSshIdentity,
                            &draft.key_path,
                            cx,
                        ))
                        .child(crate::ui::components::PasswordField::new(
                            "Key passphrase (optional)",
                            draft.passphrase.clone(),
                        ));
                }
                if let Some(error) = &draft.error {
                    editor = editor.child(crate::ui::components::error_notice(error.clone()));
                }
                let buttons = div().flex().flex_wrap().gap_2();
                let buttons = if self.inspector_coordinator.is_saving() {
                    buttons.child(caption("Creating identity…"))
                } else {
                    buttons
                        .child(
                            AppButton::with_icon(
                                "cancel-inline-group-identity",
                                "Cancel identity",
                                ButtonVariant::Ghost,
                                ActionIcon::Close,
                            )
                            .on_click(
                                cx.listener(|app, _, _, cx| app.cancel_group_identity_draft(cx)),
                            ),
                        )
                        .child(
                            AppButton::with_icon(
                                "save-inline-group-identity",
                                "Create and select",
                                ButtonVariant::Primary,
                                ActionIcon::Save,
                            )
                            .on_click(cx.listener(
                                move |app, _, _, cx| app.save_group_identity_draft(windows, cx),
                            )),
                        )
                };
                row = row.child(simple_section("New reusable identity", editor
                    .child(caption("Creates an identity in this vault now. Save the group to apply it to hosts."))
                    .child(buttons)));
            }
            None => {
                row =
                    row.child(
                        AppButton::with_icon(
                            gpui::SharedString::from(format!("create-group-{key}-identity")),
                            if windows {
                                "Create Windows identity"
                            } else {
                                "Create SSH identity"
                            },
                            ButtonVariant::Ghost,
                            ActionIcon::Key,
                        )
                        .on_click(cx.listener(move |app, _, _, cx| {
                            app.open_group_identity_draft(windows, cx)
                        })),
                    );
            }
            _ => {}
        }
        row
    }

    fn select_group_identity(
        &mut self,
        windows: bool,
        identity: Option<i64>,
        cx: &mut Context<Self>,
    ) {
        if self.inspector_coordinator.is_saving() {
            return;
        }
        if let Some(ins) = &mut self.group_inspector {
            ins.group_picker = None;
            let selected = if windows {
                &mut ins.windows_identity_id
            } else {
                &mut ins.identity_id
            };
            if *selected != identity {
                *selected = identity;
                self.inspector_mark_dirty(cx);
            } else {
                cx.notify();
            }
        }
    }

    /// Helper to open a group inspector in a specific mode.
    pub(crate) fn open_group_inspector_mode(
        &mut self,
        group_name: &str,
        mode: InspectorMode,
        cx: &mut Context<Self>,
    ) {
        let vault_id = self.active_vault_id.clone();
        let target = InspectorTarget::Group(Some(group_name.to_string()));
        if self
            .inspector_coordinator
            .open(vault_id, target, mode, None)
        {
            self.selected_host_id = None;
            self.open_group_inspector(group_name, cx);
        }
        cx.notify();
    }
}
