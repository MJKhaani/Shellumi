//! Desktop workspaces page.
use super::*;

impl Shellumi {
    pub(super) fn workspaces_page(&self, cx: &mut Context<Self>) -> gpui::Div {
        use super::public_inventory::{
            inventory_grid, inventory_name_cell, inventory_table, inventory_table_row,
            inventory_text_cell,
        };
        use crate::ui::icon::{Icon, IconName};
        use shellumi_ui::components::button::{AppButton, ButtonVariant};

        let list_mode = self.desktop.workspaces_list;
        let mut grid = if list_mode {
            inventory_table(&["NAME", "LAYOUT / SESSIONS", "ACTIONS"])
        } else {
            inventory_grid()
        };
        for (index, workspace) in self.workspaces.iter().enumerate() {
            let id = workspace.id;
            let name = workspace.name.clone();
            let glyph = match index % 4 {
                0 => "◉",
                1 => "⌘",
                2 => "▣",
                _ => "▧",
            };
            let actions =
                div()
                    .flex()
                    .flex_wrap()
                    .gap_2()
                    .child(primary(("open-workspace", id as u64), "Open").on_click(
                        cx.listener(move |app, _, window, cx| app.load_workspace(id, window, cx)),
                    ))
                    .child(
                        button(("edit-workspace", id as u64), "Edit").on_click(cx.listener(
                            move |app, _, _, cx| {
                                app.open_workspace_inspector_mode(
                                    Some(id),
                                    crate::ui::inspector::InspectorMode::Edit,
                                    cx,
                                );
                            },
                        )),
                    )
                    .child(button(("delete-workspace", id as u64), "Delete").on_click(
                        cx.listener(move |app, _, _, cx| {
                            app.desktop.confirm = Some((
                                format!("Delete workspace '{name}'?"),
                                Command::DeleteWorkspace(id),
                            ));
                            cx.notify();
                        }),
                    ));
            if list_mode {
                grid = grid.child(
                    inventory_table_row(false)
                        .child(inventory_name_cell("workspaces", workspace.name.clone()))
                        .child(inventory_text_cell(format!(
                            "{} · {} sessions",
                            shellumi_core::workspace::WorkspaceSplitTree::label(&workspace.layout),
                            workspace.sessions.len(),
                        )))
                        .child(div().flex_1().min_w_0().child(actions)),
                );
                continue;
            }
            let mut preview = div()
                .flex()
                .flex_wrap()
                .gap_1()
                .p_3()
                .rounded_md()
                .border_1()
                .border_color(rgb(MacTheme::BORDER))
                .bg(rgb(MacTheme::CONTENT_BG));
            for session in &workspace.sessions {
                preview = preview.child(
                    div()
                        .w(px(140.0))
                        .max_w_full()
                        .p_2()
                        .rounded_md()
                        .border_1()
                        .border_color(rgb(MacTheme::BORDER))
                        .bg(rgb(MacTheme::SURFACE))
                        .text_xs()
                        .text_color(rgb(MacTheme::ACCENT_BLUE))
                        .child(session.name.clone()),
                );
            }
            grid = grid.child(
                panel()
                    .w(px(320.0))
                    .max_w_full()
                    .flex()
                    .flex_col()
                    .gap_3()
                    .child(
                        div()
                            .flex()
                            .items_center()
                            .gap_3()
                            .child(
                                div()
                                    .w(px(35.0))
                                    .h(px(35.0))
                                    .rounded_md()
                                    .bg(rgb(MacTheme::BADGE_DEEP_BLUE))
                                    .flex()
                                    .items_center()
                                    .justify_center()
                                    .text_color(rgb(MacTheme::ACCENT_BLUE))
                                    .font_weight(FontWeight::BOLD)
                                    .child(glyph),
                            )
                            .child(
                                div()
                                    .flex_1()
                                    .min_w_0()
                                    .flex()
                                    .flex_col()
                                    .child(heading(workspace.name.clone()))
                                    .child(muted(workspace.description.clone().unwrap_or_else(
                                        || {
                                            format!(
                                                "{} sessions · {}",
                                                workspace.sessions.len(),
                                                shellumi_core::workspace::WorkspaceSplitTree::label(
                                                    &workspace.layout
                                                )
                                            )
                                        },
                                    ))),
                            ),
                    )
                    .child(preview)
                    .child(muted(format!(
                        "{} sessions · {}",
                        workspace.sessions.len(),
                        shellumi_core::workspace::WorkspaceSplitTree::label(&workspace.layout)
                    )))
                    .child(actions),
            );
        }
        if self.workspaces.is_empty() {
            grid=grid.child(empty("Build your workspace","Save named layouts containing local shells and SSH hosts. Opening a workspace starts new sessions."));
        }
        let action_bar = div()
            .id("workspaces-action-bar")
            .flex()
            .items_center()
            .justify_between()
            .flex_wrap()
            .gap_2()
            .px_6()
            .py_3()
            .border_b_1()
            .border_color(rgb(MacTheme::BORDER))
            .child(heading("Saved workspaces"))
            .child(
                div()
                    .flex()
                    .items_center()
                    .flex_wrap()
                    .gap_2()
                    .child(
                        AppButton::responsive_toolbar(
                            "workspaces-view-toggle",
                            Icon::new(if list_mode {
                                IconName::ListView
                            } else {
                                IconName::GridView
                            })
                            .size(18.0),
                            if list_mode {
                                "List view (switch to grid)"
                            } else {
                                "Grid view (switch to list)"
                            },
                            ButtonVariant::Secondary,
                            false,
                            true,
                        )
                        .on_click(cx.listener(|app, _, _, cx| {
                            app.set_inventory_list(
                                crate::app_appearance::InventorySection::Workspaces,
                                !app.desktop.workspaces_list,
                                cx,
                            );
                        })),
                    )
                    .child(
                        primary("new-workspace", "+ New workspace").on_click(cx.listener(
                            |app, _, _, cx| {
                                app.open_workspace_inspector_mode(
                                    None,
                                    crate::ui::inspector::InspectorMode::Create,
                                    cx,
                                );
                            },
                        )),
                    ),
            );

        let content_scroll = div()
            .id("workspaces-content-scroll")
            .flex_1()
            .min_h_0()
            .overflow_y_scroll()
            .p_6()
            .child(grid);

        div()
            .flex_1()
            .min_w_0()
            .h_full()
            .flex()
            .flex_col()
            .bg(rgb(MacTheme::CONTENT_BG))
            .child(action_bar)
            .child(content_scroll)
    }
}
