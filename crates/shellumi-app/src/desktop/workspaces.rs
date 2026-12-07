//! Desktop workspaces page.
use super::*;
use shellumi_core::{WorkspaceLayout, WorkspaceSession};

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
        for (index, workspace) in self.desktop_workspaces().enumerate() {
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
                        .child(inventory_text_cell(workspace_layout_summary(workspace)))
                        .child(div().flex_1().min_w_0().child(actions)),
                );
                continue;
            }
            let preview = workspace_preview(&workspace.layout, &workspace.sessions);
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
                                    .children(workspace.description.clone().map(muted)),
                            ),
                    )
                    .child(preview)
                    .child(muted(workspace_layout_summary(workspace)))
                    .child(actions),
            );
        }
        if self.desktop_workspaces().next().is_none() {
            grid = grid.child(empty(
                "Build your workspace",
                "Add two or more terminal panes, or split a live terminal and choose Save workspace. Opening a workspace starts fresh sessions.",
            ));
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

fn workspace_layout_summary(workspace: &SavedWorkspace) -> String {
    let count = workspace.sessions.len();
    let unit = if count == 1 { "pane" } else { "panes" };
    let layout = shellumi_core::workspace::WorkspaceSplitTree::label(&workspace.layout);
    format!("{layout} · {count} {unit}")
}

fn workspace_preview(layout: &str, sessions: &[WorkspaceSession]) -> gpui::Div {
    use shellumi_core::workspace::WorkspaceSplitTree;

    let frame = div()
        .h(px(106.0))
        .w_full()
        .min_w_0()
        .overflow_hidden()
        .p_1()
        .rounded_md()
        .border_1()
        .border_color(rgb(MacTheme::BORDER))
        .bg(rgb(MacTheme::CONTENT_BG));
    let preview = match WorkspaceSplitTree::decode(layout, sessions.len()) {
        Ok(Some(tree)) => {
            let panes: Vec<_> = sessions
                .iter()
                .map(|session| (session.pane_index, session.name.as_str()))
                .collect();
            render_workspace_tree(&tree, &panes)
        }
        Err(_) => return frame.child(muted("Layout preview unavailable")),
        Ok(None) if sessions.is_empty() => return frame.child(muted("No saved panes")),
        Ok(None) => {
            let mut ordered: Vec<_> = sessions.iter().collect();
            ordered.sort_by_key(|session| session.pane_index);
            let preset = WorkspaceLayout::parse(layout);
            if preset == Some(WorkspaceLayout::DualGrid) {
                let mut preview = div().size_full().gap_1().grid().grid_cols(2).grid_rows(2);
                for session in ordered {
                    preview = preview.child(workspace_preview_pane(&session.name));
                }
                preview
            } else {
                // Older presets reconstruct the same split tree as terminal launch.
                let ids: Vec<_> = (0..sessions.len() as u64).collect();
                let direction = match preset {
                    Some(WorkspaceLayout::SplitVertical) => Some(SplitDirection::Vertical),
                    Some(WorkspaceLayout::SplitHorizontal) => Some(SplitDirection::Horizontal),
                    _ => None,
                };
                let Some(tree) = SplitNode::from_panes(&ids, direction).and_then(|tree| {
                    crate::actions::workspaces::capture_split_tree(&tree, &ids).ok()
                }) else {
                    return frame.child(muted("Layout preview unavailable"));
                };
                let panes: Vec<_> = ordered
                    .into_iter()
                    .map(|session| session.name.as_str())
                    .enumerate()
                    .collect();
                render_workspace_tree(&tree, &panes)
            }
        }
    };
    frame.child(preview)
}

fn render_workspace_tree(
    tree: &shellumi_core::workspace::WorkspaceSplitTree,
    panes: &[(usize, &str)],
) -> gpui::Div {
    use shellumi_core::workspace::WorkspaceSplitTree;
    match tree {
        WorkspaceSplitTree::Pane { index } => workspace_preview_pane(
            panes
                .iter()
                .find(|(pane_index, _)| pane_index == index)
                .map_or("Missing pane", |(_, name)| *name),
        ),
        WorkspaceSplitTree::Split {
            vertical,
            ratio,
            first,
            second,
        } => {
            // Match live terminals: the vertical divider creates left/right panes.
            let ratio = gpui::relative(ratio.clamp(0.15, 0.85));
            let branch = div().flex().min_w_0().min_h_0().overflow_hidden().gap_1();
            let first_frame = div().flex().min_h_0().min_w_0();
            let (branch, first_frame) = if *vertical {
                (branch.flex_row(), first_frame.w(ratio).h_full())
            } else {
                (branch.flex_col(), first_frame.h(ratio).w_full())
            };
            branch
                .size_full()
                .child(first_frame.child(render_workspace_tree(first, panes)))
                .child(
                    div()
                        .flex()
                        .flex_1()
                        .min_w_0()
                        .min_h_0()
                        .child(render_workspace_tree(second, panes)),
                )
        }
    }
}

fn workspace_preview_pane(name: &str) -> gpui::Div {
    div()
        .flex()
        .flex_1()
        .items_center()
        .min_h_0()
        .min_w_0()
        .overflow_hidden()
        .rounded_sm()
        .border_1()
        .border_color(rgb(MacTheme::BORDER))
        .bg(rgb(MacTheme::SURFACE))
        .px_1()
        .child(
            div()
                .min_w_0()
                .truncate()
                .text_xs()
                .text_color(rgb(MacTheme::ACCENT_BLUE))
                .child(name.to_owned()),
        )
}
