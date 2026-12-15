//! Hosts inventory page and editor rendering.
use super::*;
use crate::ui::icon::{Icon, IconName};
use shellumi_core::HostGroup;
use shellumi_ui::components::button::{AppButton, ButtonSize, ButtonVariant};
use shellumi_ui::components::inventory_toolbar::{action_group, inventory_toolbar};
use shellumi_ui::components::scrollbar::with_vertical_scrollbar;
use shellumi_ui::components::status::nested_groups_indicator;
use std::collections::{HashMap, HashSet};

fn compact_quick_connect_at_width(viewport_width: f32, sidebar_width: f32) -> bool {
    // The toolbar spans the entire Hosts column; its inspector sits below it.
    // Reserve room for both action groups and the 276px inline field.
    viewport_width - sidebar_width < 820.0
}

fn quick_connect_error_notice(error: &str) -> gpui::Div {
    shellumi_ui::components::notice::notice_card(
        shellumi_ui::components::notice::NoticeKind::Error,
        None,
        error.to_owned(),
    )
}

#[cfg(test)]
#[test]
fn quick_connect_collapses_using_hosts_column_width() {
    assert!(!compact_quick_connect_at_width(1000.0, 56.0));
    assert!(compact_quick_connect_at_width(1000.0, 230.0));
    assert!(!compact_quick_connect_at_width(876.0, 56.0));
    assert!(compact_quick_connect_at_width(875.0, 56.0));
}

/// Browse-time index for group links in the active vault. It does not change
/// host assignments or flatten the subgroup navigation.
pub(crate) struct GroupTree<'a> {
    children: HashMap<&'a str, Vec<&'a str>>,
    parents: HashMap<&'a str, Option<&'a str>>,
}

impl<'a> GroupTree<'a> {
    pub(crate) fn new(groups: &'a [HostGroup]) -> Self {
        let mut children: HashMap<&str, Vec<&str>> = HashMap::new();
        for group in groups {
            if let Some(parent) = group.parent_group.as_deref() {
                children
                    .entry(parent)
                    .or_default()
                    .push(group.name.as_str());
            }
        }
        let parents = groups
            .iter()
            .map(|group| (group.name.as_str(), group.parent_group.as_deref()))
            .collect();
        Self { children, parents }
    }

    fn parent_of(&self, name: &str) -> Option<&'a str> {
        self.parents.get(name).copied().flatten()
    }

    fn path(&self, current: &'a str) -> Vec<(&'a str, &'a str)> {
        let mut reverse_path = Vec::new();
        let mut seen = HashSet::new();
        let mut next = Some(current);
        while let Some(name) = next {
            if !seen.insert(name) {
                // A legacy cycle does not have a truthful root-to-leaf path.
                return vec![(current, current)];
            }
            let parent = self
                .parent_of(name)
                .filter(|parent| self.parents.contains_key(parent));
            reverse_path.push((name, subgroup_display_name(name, parent)));
            next = parent;
        }
        reverse_path.reverse();
        reverse_path
    }

    fn has_subgroups(&self, name: &str) -> bool {
        self.children.contains_key(name)
    }

    pub(crate) fn subtree(&self, root: &'a str) -> HashSet<&'a str> {
        let mut seen = HashSet::new();
        let mut pending = vec![root];
        while let Some(name) = pending.pop() {
            // Also bounds traversal if a legacy vault exposes a cycle.
            if !seen.insert(name) {
                continue;
            }
            if let Some(children) = self.children.get(name) {
                pending.extend(children.iter().copied());
            }
        }
        seen
    }
}

fn inventory_login_label(username: &str) -> &str {
    match username {
        shellumi_core::group::INHERITED_USERNAME => "Inherits group login",
        "" | "-" => "Default login",
        name => name,
    }
}

fn inventory_endpoint(host: &SavedHost) -> String {
    let destination = &host.destination;
    let endpoint = format_endpoint(
        destination.username(),
        destination.host(),
        destination.port().get(),
    );
    if destination.username() == shellumi_core::group::INHERITED_USERNAME {
        format!("{endpoint} · Group login")
    } else {
        endpoint
    }
}

pub(crate) fn visible_inventory_hosts<'a>(
    hosts: &'a [SavedHost],
    group_scope: Option<&HashSet<&str>>,
    active_tag: Option<&str>,
    query: &str,
) -> Vec<&'a SavedHost> {
    hosts
        .iter()
        .filter(|host| {
            group_scope.is_none_or(|scope| {
                host.group_name
                    .as_deref()
                    .is_some_and(|name| scope.contains(name))
            }) && active_tag.is_none_or(|tag| host.tags.iter().any(|item| item == tag))
                && (query.is_empty()
                    || host.name.to_lowercase().contains(query)
                    || host.destination.host().to_lowercase().contains(query)
                    || inventory_login_label(host.destination.username())
                        .to_lowercase()
                        .contains(query)
                    || host
                        .group_name
                        .as_ref()
                        .is_some_and(|group| group.to_lowercase().contains(query))
                    || host
                        .tags
                        .iter()
                        .any(|tag| tag.to_lowercase().contains(query)))
        })
        .collect()
}

fn visible_inventory_groups<'a>(
    hosts: &'a [SavedHost],
    tree: &GroupTree<'a>,
    selected: Option<&'a str>,
    scope: Option<&HashSet<&str>>,
    active_tag: Option<&str>,
    query: &str,
) -> Vec<&'a str> {
    let query = group_search_key(query);
    let mut groups: Vec<_> = hosts
        .iter()
        .filter_map(|host| host.group_name.as_deref())
        .chain(tree.parents.keys().copied())
        .collect();
    groups.sort_unstable();
    groups.dedup();
    // Walk the ancestry of tagged hosts once, not the subtree of each group.
    let mut tagged_groups = HashSet::new();
    if let Some(tag) = active_tag {
        for host in hosts
            .iter()
            .filter(|host| host.tags.iter().any(|value| value == tag))
        {
            let mut cursor = host.group_name.as_deref();
            while let Some(group) = cursor {
                if !tagged_groups.insert(group) {
                    break;
                }
                cursor = tree.parent_of(group);
            }
        }
    }
    groups.retain(|name| {
        let in_scope = if query.is_empty() && active_tag.is_none() {
            tree.parent_of(name) == selected
        } else {
            Some(*name) != selected && scope.is_none_or(|scope| scope.contains(name))
        };
        in_scope
            && (active_tag.is_none() || tagged_groups.contains(name))
            && (query.is_empty()
                || group_aliases(tree, name)
                    .iter()
                    .any(|alias| alias.contains(&query)))
    });
    groups
}

#[cfg(feature = "monitoring-acceptance")]
pub(crate) mod acceptance;

/// Discovery groups may have a parent-qualified storage name to stay unique.
/// Strip only the verified parent prefix for display; navigation uses the full key.
fn subgroup_display_name<'a>(name: &'a str, parent: Option<&str>) -> &'a str {
    parent
        .filter(|parent| !parent.is_empty())
        .and_then(|parent| name.strip_prefix(parent))
        .and_then(|rest| rest.strip_prefix(" / "))
        .filter(|label| !label.trim().is_empty())
        .unwrap_or(name)
}

/// Match both the stored key and what the Hosts view actually displays.
pub(crate) fn group_search_key(text: &str) -> String {
    text.split(['/', '›', '>'])
        .map(|part| part.trim().to_lowercase())
        .collect::<Vec<_>>()
        .join("/")
}

fn group_aliases(tree: &GroupTree<'_>, name: &str) -> [String; 3] {
    let path = tree.path(name);
    let leaf = path.last().map_or(name, |(_, leaf)| *leaf);
    let path = path
        .iter()
        .map(|(_, label)| *label)
        .collect::<Vec<_>>()
        .join("/");
    [
        group_search_key(name),
        group_search_key(leaf),
        group_search_key(&path),
    ]
}

/// Prefer an exact stored key, then allow a unique visible label or path.
/// Ambiguous labels must be selected from the list instead of creating a group.
pub(crate) fn resolve_host_group<'a>(
    groups: &'a [shellumi_core::HostGroup],
    typed: &str,
) -> Result<Option<&'a shellumi_core::HostGroup>, ()> {
    if typed.is_empty() {
        return Ok(None);
    }
    if let Some(group) = groups.iter().find(|group| group.name == typed) {
        return Ok(Some(group));
    }
    let query = group_search_key(typed);
    let tree = GroupTree::new(groups);
    for indices in [0..1, 1..3] {
        let mut matches = groups
            .iter()
            .filter(|group| group_aliases(&tree, &group.name)[indices.clone()].contains(&query));
        if let Some(group) = matches.next() {
            return if matches.next().is_none() {
                Ok(Some(group))
            } else {
                Err(())
            };
        }
    }
    Ok(None)
}

/// Start with the five largest subtrees, but always rank exact matches ahead
/// of substring matches while searching.
pub(crate) fn host_group_choices<'a>(
    groups: &'a [shellumi_core::HostGroup],
    assignments: impl Iterator<Item = &'a str>,
    selected: &str,
) -> Vec<(&'a str, String)> {
    use std::collections::HashMap;
    let tree = GroupTree::new(groups);
    let by_name: HashMap<_, _> = groups.iter().map(|g| (g.name.as_str(), g)).collect();
    let mut counts = HashMap::new();
    for group in assignments {
        *counts.entry(group).or_insert(0) += 1;
        let mut parent = by_name.get(group).and_then(|g| g.parent_group.as_deref());
        for _ in 1..64 {
            let Some(current) = parent.and_then(|n| by_name.get(n)) else {
                break;
            };
            *counts.entry(current.name.as_str()).or_insert(0) += 1;
            parent = current.parent_group.as_deref();
        }
    }
    let query = group_search_key(selected);
    let mut choices: Vec<_> = groups
        .iter()
        .map(|group| group.name.as_str())
        .chain(
            counts
                .keys()
                .copied()
                .filter(|name| !by_name.contains_key(name)),
        )
        .filter_map(|name| {
            let aliases = group_aliases(&tree, name);
            let score = if query.is_empty() {
                0
            } else if name == selected {
                4
            } else if aliases[0] == query {
                3
            } else if aliases[1..].contains(&query) {
                2
            } else if aliases.iter().any(|alias| alias.contains(&query)) {
                1
            } else {
                return None;
            };
            let path = tree
                .path(name)
                .iter()
                .map(|(_, label)| *label)
                .collect::<Vec<_>>()
                .join(" › ");
            Some((name, path, score, counts.get(name).copied().unwrap_or(0)))
        })
        .collect();
    choices.sort_by(|(a, _, a_score, a_count), (b, _, b_score, b_count)| {
        b_score
            .cmp(a_score)
            .then_with(|| b_count.cmp(a_count))
            .then_with(|| a.cmp(b))
    });
    choices.truncate(5);
    choices
        .into_iter()
        .map(|(name, label, _, _)| (name, label))
        .collect()
}

#[cfg(test)]
#[test]
fn hosts_inventory_filters_groups_and_searches_nested_paths() {
    let mut groups: Vec<_> = ["Lab", "Lab / Switches", "Office", "Office / Switches"]
        .into_iter()
        .map(|name| HostGroup::new(name, None, None, &[]).unwrap())
        .collect();
    groups[1].parent_group = Some("Lab".into());
    groups[3].parent_group = Some("Office".into());
    let tree = GroupTree::new(&groups);
    assert_eq!(
        visible_inventory_groups(&[], &tree, None, None, None, ""),
        ["Lab", "Office"]
    );
    assert_eq!(
        visible_inventory_groups(&[], &tree, None, None, None, "SwItCh"),
        ["Lab / Switches", "Office / Switches"]
    );
    let scope = tree.subtree("Lab");
    assert_eq!(
        visible_inventory_groups(&[], &tree, Some("Lab"), Some(&scope), None, "lab › switch"),
        ["Lab / Switches"]
    );
    assert!(visible_inventory_groups(&[], &tree, None, None, Some("production"), "").is_empty());
    assert!(visible_inventory_groups(&[], &tree, None, None, None, "missing").is_empty());
}

#[cfg(test)]
#[test]
fn group_search_shows_exact_small_groups_and_resolves_visible_paths() {
    let mut groups: Vec<_> = [
        "A", "B", "C", "D", "E", "F", "A / tiny", "tiny-1", "tiny-2", "tiny-3", "tiny-4", "tiny-5",
    ]
    .into_iter()
    .map(|name| shellumi_core::HostGroup::new(name, None, None, &[]).unwrap())
    .collect();
    groups[5].parent_group = Some("A".into());
    groups[6].parent_group = Some("A".into());
    let assignments = [
        "F", "F", "B", "missing", "tiny-1", "tiny-2", "tiny-3", "tiny-4", "tiny-5",
    ];
    let choices = |query| host_group_choices(&groups, assignments.into_iter(), query);
    assert_eq!(
        choices("")
            .iter()
            .map(|(name, _)| *name)
            .collect::<Vec<_>>(),
        ["A", "F", "B", "missing", "tiny-1"]
    );
    assert_eq!(choices("tiny")[0], ("A / tiny", "A › tiny".into()));
    assert_eq!(choices(" a/tin ")[0].0, "A / tiny");
    assert_eq!(
        resolve_host_group(&groups, "a › tiny")
            .unwrap()
            .unwrap()
            .name,
        "A / tiny"
    );
    let mut other = shellumi_core::HostGroup::new("B / tiny", None, None, &[]).unwrap();
    other.parent_group = Some("B".into());
    groups.push(other);
    assert!(resolve_host_group(&groups, "tiny").is_err());
    assert_eq!(
        resolve_host_group(&groups, "B/tiny").unwrap().unwrap().name,
        "B / tiny"
    );
}

fn inventory_group_name(name: &str, has_subgroups: bool) -> gpui::Div {
    let name = gpui::SharedString::from(name.to_owned());
    div()
        .flex_1()
        .min_w_0()
        .flex()
        .items_center()
        .gap_1()
        .child(
            div()
                .min_w_0()
                .text_sm()
                .font_weight(FontWeight::SEMIBOLD)
                .text_color(rgb(MacTheme::TEXT_PRIMARY))
                .truncate()
                .child(name),
        )
        .children(has_subgroups.then(|| nested_groups_indicator("nested-groups")))
}

fn host_grid_caption(
    id: i64,
    name: gpui::SharedString,
    name_text: gpui::StyledText,
    detail: String,
) -> gpui::Div {
    use shellumi_ui::components::button::AppTooltip;

    div()
        .flex_1()
        .min_w_0()
        .flex()
        .flex_col()
        .gap_0p5()
        .child(
            div()
                .id(("host-grid-label", id as u64))
                .w_full()
                .overflow_hidden()
                .whitespace_nowrap()
                .text_sm()
                .font_weight(FontWeight::SEMIBOLD)
                .text_color(rgb(MacTheme::TEXT_PRIMARY))
                // Clip at the final card width instead of asking the text engine
                // to ellipsize during the zero-width flex measurement pass.
                .tooltip(move |_, cx| cx.new(|_| AppTooltip(name.clone())).into())
                .child(name_text),
        )
        .child(
            div()
                .w_full()
                .overflow_hidden()
                .whitespace_nowrap()
                .text_xs()
                .text_color(rgb(MacTheme::TEXT_SECONDARY))
                .child(detail),
        )
}

/// A logo and its protocol fallback share the same image and frame footprint.
#[derive(Clone, Copy)]
pub(crate) enum HostIconSize {
    Grid,
    List,
}

impl HostIconSize {
    pub(crate) fn image_side(self) -> f32 {
        match self {
            Self::Grid => 30.0,
            Self::List => 22.0,
        }
    }

    pub(crate) fn slot(self, image: gpui::AnyElement) -> gpui::Div {
        let width = match self {
            Self::Grid => 38.0,
            Self::List => 28.0,
        };
        div()
            .size(px(width))
            .flex_shrink_0()
            .flex()
            .items_center()
            .justify_center()
            .child(image)
    }

    pub(crate) fn artwork(
        self,
        os_logo: Option<&str>,
        protocol_icon: IconName,
    ) -> gpui::AnyElement {
        let side = self.image_side();
        match os_logo {
            Some(logo) => crate::ui::icon::render_icon(logo, false, side),
            None => Icon::new(protocol_icon).size(side).into_any_element(),
        }
    }
}

impl Shellumi {
    fn inventory_host_icon(&self, host: &SavedHost, size: HostIconSize) -> gpui::Div {
        let protocol_icon = match host.protocol() {
            ConnectionProtocol::Ssh => IconName::Ssh,
            ConnectionProtocol::Serial => IconName::Serial,
            ConnectionProtocol::Mosh => IconName::Mosh,
            ConnectionProtocol::Telnet => IconName::Terminal,
            ConnectionProtocol::Local => IconName::LocalTerminal,
            ConnectionProtocol::Vnc => IconName::Vnc,
            ConnectionProtocol::WinRm => IconName::Terminal,
            ConnectionProtocol::Rdp => IconName::Rdp,
        };
        let image = size.artwork(self.saved_host_logo(host), protocol_icon);
        size.slot(self.inventory_reachability_icon(host, image, size.image_side()))
    }

    /// Use the same connection pipeline as the inspector, without selecting a host.
    fn connect_inventory_host(&mut self, id: i64, window: &mut Window, cx: &mut Context<Self>) {
        let host = match &self.hosts {
            HostState::Loaded(hosts) => hosts.iter().find(|host| host.id == id).cloned(),
            _ => None,
        };
        let Some(host) = host else {
            self.desktop.message = Some("The saved host is no longer available.".into());
            cx.notify();
            return;
        };
        if self.prepare_new_session_view(cx) {
            self.connect(&host, window, cx);
        }
    }

    fn inventory_connect_button(
        &self,
        id: i64,
        cx: &mut Context<Self>,
    ) -> gpui::Stateful<gpui::Div> {
        AppButton::responsive_toolbar(
            ("inventory-connect", id as u64),
            Icon::new(IconName::Connect).size(18.0),
            "Connect to host",
            ButtonVariant::Secondary,
            false,
            true,
        )
        .flex_shrink_0()
        .on_click(cx.listener(move |app, _, window, cx| {
            cx.stop_propagation();
            app.connect_inventory_host(id, window, cx);
        }))
    }

    pub(crate) fn quick_connect_is_compact(&self, window: &Window) -> bool {
        compact_quick_connect_at_width(
            window.viewport_size().width.to_f64() as f32,
            self.workspace_sidebar_width(),
        )
    }

    fn render_hosts_quick_connect(&self, compact: bool, cx: &mut Context<Self>) -> gpui::Div {
        if !compact {
            return div()
                .w(px(276.0))
                .flex_shrink_0()
                .child(self.render_quick_connect_field(cx));
        }

        let open = self.quick_connect_popover_open;
        let trigger = AppButton::responsive_toolbar(
            "hosts-quick-connect-trigger",
            Icon::new(IconName::Search).size(20.0).active(open),
            "Quick Connect",
            ButtonVariant::Secondary,
            open,
            true,
        )
        .on_click(cx.listener(move |app, _, window, cx| {
            if open {
                app.quick_connect_popover_open = false;
                window.focus(&app.focus);
                cx.notify();
            } else {
                app.trigger_quick_connect(window, cx);
            }
        }));
        let popover = open.then(|| {
            div()
                .id("hosts-quick-connect-popover")
                .track_focus(&self.quick_connect_popover_focus)
                .gap_2()
                .child(self.render_quick_connect_field(cx))
                .children(
                    self.quick_connect_error
                        .as_ref()
                        .map(|error| quick_connect_error_notice(error)),
                )
        });
        div()
            .w(px(32.0))
            .flex_shrink_0()
            .child(shellumi_ui::components::form::combo_box(
                trigger, popover, 344.0,
            ))
    }

    pub(crate) fn render_hosts_view(
        &mut self,
        root: gpui::Stateful<gpui::Div>,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) -> gpui::Stateful<gpui::Div> {
        self.reconcile_host_reachability(cx);
        let hosts = match &self.hosts {
            HostState::Loaded(hosts) => hosts.as_slice(),
            _ => &[],
        };
        let search_val = self.search_input.read(cx).value().trim().to_lowercase();
        let quick_val = self
            .quick_connect_input
            .read(cx)
            .value()
            .trim()
            .to_lowercase();
        let query = if !quick_val.is_empty() {
            quick_val
        } else {
            search_val
        };

        let group_tree = GroupTree::new(&self.desktop.groups);
        let group_scope = self
            .selected_group
            .as_deref()
            .map(|name| group_tree.subtree(name));
        let mut filtered = visible_inventory_hosts(
            hosts,
            group_scope.as_ref(),
            self.active_tag_filter.as_deref(),
            &query,
        );
        let selected = filtered
            .iter()
            .copied()
            .find(|host| Some(host.id) == self.selected_host_id);

        let compact_quick_connect = self.quick_connect_is_compact(window);
        if !compact_quick_connect {
            self.quick_connect_popover_open = false;
        }
        let quick_connect = self.render_hosts_quick_connect(compact_quick_connect, cx);

        // Termius Sub-Action Bar
        let view_mode_menu = self.render_hosts_view_mode_menu(cx);

        let tags_filter_menu = self.render_hosts_tags_filter_menu(hosts, cx);

        let sort_menu = self.render_hosts_sort_menu(cx);

        let profile_menu = self.render_hosts_profile_menu(cx);

        let tag_filter_active = self.active_tag_filter.is_some() || self.tag_filter_popover_open;
        let action_bar = inventory_toolbar(
            "hosts-action-bar",
            action_group()
                .child(
                    AppButton::control("add-host", ButtonVariant::Primary, ButtonSize::Md, false)
                        .on_click(cx.listener(|app, _, _, cx| app.inspector_new_host(cx)))
                        .child(crate::ui::icon::render_icon("add_host", false, 20.0))
                        .child("New host"),
                )
                .child(
                    AppButton::control(
                        "add-group",
                        ButtonVariant::Secondary,
                        ButtonSize::Md,
                        false,
                    )
                    .on_click(cx.listener(|app, _, _, cx| app.inspector_new_group(cx)))
                    .child(Icon::new(IconName::Groups).size(20.0))
                    .child("New group"),
                )
                .child(self.host_library_actions(cx)),
            action_group()
                .child(quick_connect)
                .child(
                    AppButton::responsive_toolbar(
                        "hosts-view-mode",
                        Icon::new(if self.view_mode == HostViewMode::Grid {
                            IconName::GridView
                        } else {
                            IconName::ListView
                        })
                        .size(20.0)
                        .active(self.view_mode_menu_open),
                        "View options",
                        ButtonVariant::Secondary,
                        self.view_mode_menu_open,
                        true,
                    )
                    .on_click(cx.listener(|app, _, _, cx| {
                        app.view_mode_menu_open = !app.view_mode_menu_open;
                        app.quick_connect_popover_open = false;
                        app.tag_filter_popover_open = false;
                        app.sort_menu_open = false;
                        app.profile_menu_open = false;
                        cx.notify();
                    })),
                )
                .child(
                    AppButton::responsive_toolbar(
                        "hosts-tags-filter",
                        Icon::new(IconName::Tag)
                            .size(20.0)
                            .active(tag_filter_active),
                        "Filter by tag",
                        ButtonVariant::Secondary,
                        tag_filter_active,
                        true,
                    )
                    .on_click(cx.listener(|app, _, _, cx| {
                        app.tag_filter_popover_open = !app.tag_filter_popover_open;
                        app.quick_connect_popover_open = false;
                        app.view_mode_menu_open = false;
                        app.sort_menu_open = false;
                        app.profile_menu_open = false;
                        cx.notify();
                    })),
                )
                .child(
                    AppButton::responsive_toolbar(
                        "hosts-sort",
                        Icon::new(IconName::CalendarSort)
                            .size(20.0)
                            .active(self.sort_menu_open),
                        "Sort hosts",
                        ButtonVariant::Secondary,
                        self.sort_menu_open,
                        true,
                    )
                    .on_click(cx.listener(|app, _, _, cx| {
                        app.sort_menu_open = !app.sort_menu_open;
                        app.quick_connect_popover_open = false;
                        app.view_mode_menu_open = false;
                        app.tag_filter_popover_open = false;
                        app.profile_menu_open = false;
                        cx.notify();
                    })),
                )
                .child(
                    AppButton::responsive_toolbar(
                        "hosts-team-invite",
                        Icon::new(IconName::Profile)
                            .size(22.0)
                            .active(self.profile_menu_open),
                        "Team and profile options",
                        ButtonVariant::Secondary,
                        self.profile_menu_open,
                        true,
                    )
                    .on_click(cx.listener(|app, _, _, cx| {
                        app.profile_menu_open = !app.profile_menu_open;
                        app.quick_connect_popover_open = false;
                        app.view_mode_menu_open = false;
                        app.tag_filter_popover_open = false;
                        app.sort_menu_open = false;
                        cx.notify();
                    })),
                ),
        );

        let breadcrumbs = self.selected_group.as_deref().map(|selected| {
            use shellumi_ui::components::path_bar::path_segment;

            let path = group_tree.path(selected);
            let go_root = cx.listener(|app, _, _, cx| app.browse_host_group_path(None, cx));
            let mut bar = div()
                .id("hosts-group-path-bar")
                .flex()
                .flex_wrap()
                .items_center()
                .gap_y_1()
                .px_2()
                .child(path_segment(
                    "hosts-path-all",
                    "All hosts".into(),
                    true,
                    false,
                    window,
                    cx,
                    go_root,
                ));
            for (key, label) in path {
                let target = key.to_owned();
                let navigate =
                    cx.listener(move |app, _, _, cx| app.browse_host_group_path(Some(&target), cx));
                bar = bar.child(path_segment(
                    gpui::SharedString::from(format!("hosts-path-group-{key}")),
                    label.to_owned().into(),
                    false,
                    key == selected,
                    window,
                    cx,
                    navigate,
                ));
            }
            bar
        });

        let sidebar_width = self.workspace_sidebar_width();
        let is_inspector_open = self.inspector_coordinator.is_open();
        let viewport_w = window.viewport_size().width.to_f64() as f32;
        let layout_calc =
            ui::layout::calculate_layout(viewport_w, sidebar_width, is_inspector_open, None);
        let grid_width = (layout_calc.primary_content_width - 48.0).max(1.0);
        let card_width = responsive_card_width(grid_width, 280.0, 12.0);

        let groups = visible_inventory_groups(
            hosts,
            &group_tree,
            self.selected_group.as_deref(),
            group_scope.as_ref(),
            self.active_tag_filter.as_deref(),
            &query,
        );
        let filters_active = !query.is_empty() || self.active_tag_filter.is_some();
        let groups_section = if !groups.is_empty() {
            let list_mode = self.view_mode == HostViewMode::List;
            let mut grid = if list_mode {
                div()
                    .w_full()
                    .min_w_0()
                    .flex()
                    .flex_col()
                    .rounded_xl()
                    .overflow_hidden()
                    .border_1()
                    .border_color(rgb(MacTheme::BORDER))
                    .bg(rgb(MacTheme::SURFACE))
                    .child(
                        div()
                            .flex()
                            .items_center()
                            .px_4()
                            .py_2()
                            .text_xs()
                            .font_weight(FontWeight::BOLD)
                            .text_color(rgb(MacTheme::TEXT_TERTIARY))
                            .bg(rgb(MacTheme::INPUT_BG))
                            .border_b_1()
                            .border_color(rgb(MacTheme::BORDER))
                            .child(div().flex_1().min_w_0().child("NAME"))
                            .child(div().w(px(72.0)).flex_shrink_0().child("HOSTS"))
                            .child(div().w(px(40.0)).flex_shrink_0()),
                    )
            } else {
                div().flex().flex_wrap().gap_3()
            };
            let mut direct_host_counts: HashMap<&str, usize> = HashMap::new();
            for group in hosts.iter().filter_map(|host| host.group_name.as_deref()) {
                *direct_host_counts.entry(group).or_default() += 1;
            }
            for (idx, group) in groups.iter().enumerate() {
                let grp_name = group.to_string();
                let browse_name = grp_name.clone();
                let label = subgroup_display_name(group, group_tree.parent_of(group));
                let count: usize = group_tree
                    .subtree(group)
                    .iter()
                    .filter_map(|name| direct_host_counts.get(name))
                    .sum();
                let has_subgroups = group_tree.has_subgroups(group);
                if list_mode {
                    grid = grid.child(
                        div()
                            .id(("group-table-row", idx))
                            .w_full()
                            .min_w_0()
                            .flex()
                            .items_center()
                            .px_4()
                            .py_2p5()
                            .border_b_1()
                            .border_color(rgb(MacTheme::BORDER))
                            .hover(|s| s.bg(rgb(MacTheme::SURFACE_HOVER)))
                            .cursor_pointer()
                            .on_click(cx.listener(move |app, _, _, cx| {
                                app.inspector_select_group(&grp_name, cx);
                            }))
                            .child(
                                div()
                                    .flex_1()
                                    .min_w_0()
                                    .flex()
                                    .items_center()
                                    .gap_2()
                                    .child(
                                        div()
                                            .w(px(22.0))
                                            .h(px(22.0))
                                            .flex_shrink_0()
                                            .child(Icon::new(IconName::Groups).size(22.0)),
                                    )
                                    .child(inventory_group_name(label, has_subgroups)),
                            )
                            .child(
                                div()
                                    .w(px(72.0))
                                    .flex_shrink_0()
                                    .text_xs()
                                    .text_color(rgb(MacTheme::TEXT_SECONDARY))
                                    .child(count.to_string()),
                            )
                            .child(
                                div()
                                    .w(px(40.0))
                                    .flex_shrink_0()
                                    .flex()
                                    .justify_end()
                                    .child(
                                        AppButton::responsive_toolbar(
                                            ("browse-group-table", idx),
                                            Icon::new(IconName::Hosts).size(18.0),
                                            "Open group (hosts and child groups)",
                                            ButtonVariant::Secondary,
                                            false,
                                            true,
                                        )
                                        .on_click(
                                            cx.listener(move |app, _, _, cx| {
                                                cx.stop_propagation();
                                                app.browse_host_group(&browse_name, cx);
                                            }),
                                        ),
                                    ),
                            ),
                    );
                    continue;
                }
                let card = div()
                    .id(("group-card", idx))
                    .w(px(card_width))
                    .h(px(58.0))
                    .rounded_lg()
                    .bg(rgb(MacTheme::SURFACE))
                    .border_1()
                    .border_color(rgb(MacTheme::BORDER))
                    .p_3()
                    .flex()
                    .items_center()
                    .justify_between()
                    .gap_3()
                    .cursor_pointer()
                    .hover(|s| {
                        s.bg(rgb(MacTheme::SURFACE_HOVER))
                            .border_color(rgb(MacTheme::ACCENT_BLUE))
                    })
                    .on_click(cx.listener(move |app, _, _, cx| {
                        app.inspector_select_group(&grp_name, cx);
                    }))
                    .child(
                        div()
                            .flex()
                            .items_center()
                            .gap_3()
                            .flex_1()
                            .min_w_0()
                            .child(
                                div()
                                    .flex_shrink_0()
                                    .w(px(32.0))
                                    .h(px(32.0))
                                    .rounded_md()
                                    .bg(rgb(MacTheme::BADGE_NAVY))
                                    .flex()
                                    .items_center()
                                    .justify_center()
                                    .text_color(rgb(MacTheme::ACCENT_BLUE))
                                    .font_weight(FontWeight::BOLD)
                                    .text_sm()
                                    .child(
                                        if let Some(p) = resolve_icon_path("groups", false, 48) {
                                            div()
                                                .w(px(32.0))
                                                .h(px(32.0))
                                                .child(gpui::img(p).size_full())
                                                .into_any_element()
                                        } else {
                                            crate::ui::icon::Icon::new(
                                                crate::ui::icon::IconName::Groups,
                                            )
                                            .size(32.0)
                                            .into_any_element()
                                        },
                                    ),
                            )
                            .child(
                                div()
                                    .flex_1()
                                    .min_w_0()
                                    .flex()
                                    .flex_col()
                                    .gap_0p5()
                                    .child(inventory_group_name(label, has_subgroups))
                                    .child(
                                        div()
                                            .text_xs()
                                            .text_color(rgb(MacTheme::TEXT_SECONDARY))
                                            .child(format!(
                                                "{count} host{}",
                                                if count == 1 { "" } else { "s" }
                                            )),
                                    ),
                            ),
                    )
                    .child(
                        AppButton::responsive_toolbar(
                            ("browse-group", idx),
                            Icon::new(IconName::Hosts).size(18.0),
                            "Open group (hosts and child groups)",
                            ButtonVariant::Secondary,
                            false,
                            true,
                        )
                        .flex_shrink_0()
                        .on_click(cx.listener(move |app, _, _, cx| {
                            cx.stop_propagation();
                            app.browse_host_group(&browse_name, cx);
                        })),
                    );
                grid = grid.child(card);
            }
            Some(
                div()
                    .flex()
                    .flex_col()
                    .gap_2()
                    .child(
                        div()
                            .text_xs()
                            .font_weight(FontWeight::BOLD)
                            .text_color(rgb(MacTheme::TEXT_SECONDARY))
                            .child("Groups"),
                    )
                    .child(grid),
            )
        } else {
            None
        };

        match self.sort_mode {
            HostSortMode::AlphaAsc => filtered.sort_by_key(|a| a.name.to_lowercase()),
            HostSortMode::AlphaDesc => {
                filtered.sort_by_key(|a| std::cmp::Reverse(a.name.to_lowercase()))
            }
            HostSortMode::Newest => filtered.sort_by_key(|a| std::cmp::Reverse(a.id)),
            HostSortMode::Oldest => filtered.sort_by_key(|a| a.id),
        }

        // Hosts cards section
        let mut hosts_grid = div().flex().flex_wrap().gap_3();
        for host in &filtered {
            let id = host.id;
            let is_sel = selected.is_some_and(|s| s.id == id);
            let select_host_id = id;

            let card = div()
                .id(("host-card", id as u64))
                .w(px(card_width))
                .h(px(64.0))
                .rounded_lg()
                .bg(if is_sel {
                    rgb(MacTheme::SURFACE_ACTIVE)
                } else {
                    rgb(MacTheme::SURFACE)
                })
                .border_1()
                .border_color(if is_sel {
                    rgb(MacTheme::ACCENT_BLUE)
                } else {
                    rgb(MacTheme::BORDER)
                })
                .p_3()
                .flex()
                .items_center()
                .gap_3()
                .cursor_pointer()
                .hover(|s| {
                    if !is_sel {
                        s.bg(rgb(MacTheme::SURFACE_HOVER))
                            .border_color(rgb(MacTheme::ACCENT_BLUE))
                    } else {
                        s
                    }
                })
                .on_click(cx.listener(move |app, _, _, cx| {
                    app.inspector_select_host(select_host_id, cx);
                }))
                .child(self.inventory_host_icon(host, HostIconSize::Grid))
                .child(host_grid_caption(
                    id,
                    host.name.clone().into(),
                    gpui::StyledText::new(host.name.clone()),
                    format!(
                        "{}, {}",
                        host.protocol().display_name().to_lowercase(),
                        inventory_login_label(host.destination.username())
                    ),
                ))
                .child(self.inventory_connect_button(id, cx));
            hosts_grid = hosts_grid.child(card);
        }

        let only_group_hits = filters_active && filtered.is_empty() && !groups.is_empty();
        let empty_content = (filtered.is_empty() && !only_group_hits).then(|| {
            match &self.hosts {
                HostState::Loaded(hosts) if self.unlock_vault_modal.is_none() => {
                    let (title, detail) = if hosts.is_empty() && self.selected_group.is_none() {
                        ("No saved hosts yet", "Choose New host to save your first connection.")
                    } else if !query.is_empty() || self.active_tag_filter.is_some() {
                        ("No matching hosts or groups", "Try a different search or clear the active filters.")
                    } else if self.selected_group.is_some() {
                        ("No hosts in this group", "Hosts in this group and its subgroups will appear here.")
                    } else {
                        ("No saved hosts", "Choose New host to save a connection.")
                    };
                    shellumi_ui::components::empty_state::empty_state(Icon::new(IconName::Hosts).size(28.0), title, detail)
                }
                state => {
                    let message = match state {
                        HostState::Loading => "Opening vault and checking database…".to_owned(),
                        HostState::MigrationRequired(msg) => format!("Legacy data detected: {msg}. Please complete migration to access your vaults."),
                        HostState::Error(error) => format!("Could not load hosts: {error}"),
                        HostState::NoDatabase => "Host storage is unavailable.".to_owned(),
                        HostState::Loaded(_) => "Unlock the active vault to see its hosts.".to_owned(),
                    };
                    div().p_8().w_full().text_center().text_sm()
                        .text_color(rgb(MacTheme::TEXT_SECONDARY)).child(message)
                }
            }
        });
        let hosts_display = if let Some(empty) = empty_content {
            empty
        } else {
            match self.view_mode {
                HostViewMode::Grid => div().child(hosts_grid),
                HostViewMode::List => {
                    let mut list_col = div()
                        .id("hosts-list-table")
                        .w_full()
                        .flex()
                        .flex_col()
                        .border_1()
                        .border_color(rgb(MacTheme::BORDER))
                        .rounded_xl()
                        .overflow_hidden()
                        .bg(rgb(MacTheme::SURFACE));

                    let show_tags = viewport_w >= 1100.0;
                    let show_dest = viewport_w >= 900.0;

                    let mut header_row = div()
                        .flex()
                        .items_center()
                        .px_4()
                        .py_2()
                        .text_xs()
                        .font_weight(FontWeight::BOLD)
                        .text_color(rgb(MacTheme::TEXT_TERTIARY))
                        .bg(rgb(MacTheme::INPUT_BG))
                        .border_b_1()
                        .border_color(rgb(MacTheme::BORDER))
                        .child(div().flex_1().min_w(px(120.0)).child("NAME"))
                        .child(div().w(px(120.0)).child("GROUP"))
                        .child(div().w(px(75.0)).child("PROTOCOL"));

                    if show_dest {
                        header_row =
                            header_row.child(div().w(px(180.0)).child("DESTINATION / USER"));
                    }
                    if show_tags {
                        header_row = header_row.child(div().w(px(120.0)).child("TAGS"));
                    }
                    header_row = header_row.child(div().w(px(40.0)).flex_shrink_0());
                    list_col = list_col.child(header_row);

                    for (l_idx, host) in filtered.iter().enumerate() {
                        let id = host.id;
                        let is_sel = selected.is_some_and(|s| s.id == id);
                        let badge_fg = match host.protocol() {
                            ConnectionProtocol::Ssh => rgb(0x389bf2),
                            ConnectionProtocol::Serial => rgb(0x3dd68c),
                            ConnectionProtocol::Mosh => rgb(0xf5a623),
                            ConnectionProtocol::Telnet => rgb(0xeb5757),
                            ConnectionProtocol::Local => rgb(0x3dd68c),
                            ConnectionProtocol::Vnc => rgb(0xbb86fc),
                            ConnectionProtocol::Rdp => rgb(0x3de0d8),
                            ConnectionProtocol::WinRm => rgb(MacTheme::TEXT_SECONDARY),
                        };
                        let mut row = div()
                            .id(("host-list-row", l_idx))
                            .flex()
                            .items_center()
                            .px_4()
                            .py_2p5()
                            .border_b_1()
                            .border_color(rgb(MacTheme::BORDER))
                            .bg(if is_sel {
                                rgb(MacTheme::SURFACE_ACTIVE)
                            } else {
                                rgb(MacTheme::SURFACE)
                            })
                            .hover(|s| s.bg(rgb(MacTheme::SURFACE_HOVER)))
                            .cursor_pointer()
                            .on_click(cx.listener(move |app, _, _, cx| {
                                app.inspector_select_host(id, cx);
                            }))
                            .child(
                                div()
                                    .flex_1()
                                    .min_w(px(120.0))
                                    .flex()
                                    .items_center()
                                    .gap_2()
                                    .child(self.inventory_host_icon(host, HostIconSize::List))
                                    .child(
                                        div()
                                            .text_sm()
                                            .font_weight(FontWeight::SEMIBOLD)
                                            .text_color(rgb(MacTheme::TEXT_PRIMARY))
                                            .truncate()
                                            .child(host.name.clone()),
                                    ),
                            )
                            .child(
                                div()
                                    .w(px(120.0))
                                    .text_xs()
                                    .text_color(rgb(MacTheme::TEXT_SECONDARY))
                                    .truncate()
                                    .child(host.group_name.clone().unwrap_or_else(|| "—".into())),
                            )
                            .child(
                                div()
                                    .w(px(75.0))
                                    .text_xs()
                                    .text_color(badge_fg)
                                    .child(host.protocol().display_name()),
                            );

                        if show_dest {
                            row = row.child(
                                div()
                                    .w(px(180.0))
                                    .text_xs()
                                    .text_color(rgb(MacTheme::TEXT_SECONDARY))
                                    .truncate()
                                    .child(inventory_endpoint(host)),
                            );
                        }
                        if show_tags {
                            row =
                                row.child(div().w(px(120.0)).flex().flex_wrap().gap_1().children(
                                    host.tags.iter().map(|t| {
                                        div()
                                            .px_1p5()
                                            .py_0p5()
                                            .rounded_sm()
                                            .bg(rgb(MacTheme::INPUT_BG))
                                            .text_xs()
                                            .text_color(rgb(MacTheme::TEXT_SECONDARY))
                                            .child(t.clone())
                                    }),
                                ));
                        }

                        row = row.child(
                            div()
                                .w(px(40.0))
                                .flex_shrink_0()
                                .flex()
                                .justify_end()
                                .child(self.inventory_connect_button(id, cx)),
                        );
                        list_col = list_col.child(row);
                    }

                    div().child(list_col)
                }
            }
        };

        let host_section = (!only_group_hits).then(|| {
            div()
                .flex()
                .flex_col()
                .when(filtered.is_empty(), |section| {
                    section.flex_1().min_h(px(150.0))
                })
                .gap_2()
                .child(
                    div()
                        .text_xs()
                        .font_weight(FontWeight::BOLD)
                        .text_color(rgb(MacTheme::TEXT_SECONDARY))
                        .child("Hosts"),
                )
                .child(hosts_display)
        });
        let mut content_scroll = div()
            .id("hosts-content-scroll")
            .flex_1()
            .min_h_0()
            .overflow_y_scroll()
            .p_6()
            .flex()
            .flex_col()
            .gap_4()
            .children(breadcrumbs);
        content_scroll = if filters_active {
            // Search results never force the user to scroll past a group list.
            content_scroll
                .children(host_section)
                .children(groups_section)
        } else {
            content_scroll
                .children(groups_section)
                .children(host_section)
        };

        let scroll_key = gpui::SharedString::from(format!(
            "hosts-inventory-scrollbar/{}/{}/{}",
            self.selected_group.as_deref().unwrap_or(""),
            self.active_tag_filter.as_deref().unwrap_or(""),
            query,
        ));
        let inventory = with_vertical_scrollbar(scroll_key, content_scroll, window, cx);
        let hosts_content = self.inventory_route_entrance(inventory, "Hosts", false);
        let main_hosts_area = self.compose_workspace_with_inspector(hosts_content, window, cx);

        let mut content = div()
            .relative()
            .flex()
            .flex_col()
            .flex_1()
            .min_w_0()
            .min_h_0()
            .child(main_hosts_area);
        let body = div()
            .id("shellumi")
            .relative()
            .track_focus(&self.focus)
            .on_action(cx.listener(|app, _: &RefreshHosts, _, cx| app.load_hosts(cx)))
            .on_action(cx.listener(|app, _: &OpenVaultInNewWindow, _, cx| {
                app.open_vault_in_new_window(
                    app.active_vault_id.clone(),
                    app.active_vault.clone(),
                    cx,
                );
            }))
            .on_action(cx.listener(|app, _: &ToggleCommandPalette, window, cx| {
                app.toggle_command_palette(window, cx)
            }))
            .on_key_down(cx.listener(Self::handle_palette_key_down))
            .flex_1()
            .min_w_0()
            .min_h_0()
            .flex()
            .flex_col()
            .overflow_hidden()
            .bg(rgb(MacTheme::CONTENT_BG))
            .child(action_bar)
            .children(
                (!compact_quick_connect)
                    .then_some(self.quick_connect_error.as_ref())
                    .flatten()
                    .map(|error| {
                        div()
                            .px_6()
                            .pt_1()
                            .flex()
                            .justify_end()
                            .child(quick_connect_error_notice(error))
                    }),
            );

        if self.view_mode_menu_open
            || self.tag_filter_popover_open
            || self.sort_menu_open
            || self.profile_menu_open
            || (compact_quick_connect && self.quick_connect_popover_open)
        {
            let backdrop = div()
                .id("hosts-popover-backdrop")
                .absolute()
                .inset_0()
                .on_click(cx.listener(|app, _, window, cx| {
                    if app.quick_connect_popover_open {
                        app.quick_connect_popover_open = false;
                        window.focus(&app.focus);
                    }
                    app.view_mode_menu_open = false;
                    app.tag_filter_popover_open = false;
                    app.sort_menu_open = false;
                    app.profile_menu_open = false;
                    cx.notify();
                }));
            content = content.child(backdrop);
            if let Some(menu) = view_mode_menu {
                content = content.child(menu);
            }
            if let Some(menu) = tags_filter_menu {
                content = content.child(menu);
            }
            if let Some(menu) = sort_menu {
                content = content.child(menu);
            }
            if let Some(menu) = profile_menu {
                content = content.child(menu);
            }
        }

        let row = div()
            .flex()
            .flex_1()
            .min_h_0()
            .child(self.workspace_sidebar("Hosts", cx))
            .child(body.child(content));
        let mut result = root.child(row);
        if let Some(guard) = self.render_unsaved_changes_guard(cx) {
            result = result.child(guard);
        }
        if let Some(confirm) = self.render_delete_confirm_dialog(cx) {
            result = result.child(confirm);
        }
        if let Some(modal) = &self.conflict_modal {
            result = result.child(self.render_conflict_modal(modal, cx));
        }
        if let Some(modal) = &self.snippet_modal {
            result = result.child(self.render_snippet_modal(modal, cx));
        }
        if let Some(modal) = &self.batch_modal {
            result = result.child(self.render_batch_modal(modal, cx));
        }
        if let Some(palette) = &self.command_palette {
            result = result.child(self.render_command_palette(palette, cx));
        }
        if let Some(modal) = &self.team_modal {
            result = result.child(self.render_team_modal(modal, cx));
        }
        if let Some(modal) = &self.diagnostics_modal {
            result = result.child(self.render_diagnostics_modal(modal, cx));
        }
        if let Some(modal) = &self.mobile_modal {
            result = result.child(self.render_mobile_modal(modal, cx));
        }
        if let Some(modal) = &self.create_vault_modal {
            result = result.child(self.render_create_vault_modal(modal, cx));
        }
        if let Some(modal) = &self.unlock_vault_modal {
            result = result.child(self.render_unlock_vault_modal(modal, cx));
        }
        if let Some(modal) = &self.setup_wizard_modal {
            result = result.child(self.render_setup_wizard_modal(modal, cx));
        }
        if self.desktop.editor.is_some() || self.desktop.confirm.is_some() {
            result = self.desktop_overlays(result, cx);
        } else {
            if let Some(modal) = &self.invite_modal {
                result = result.child(self.render_invite_team_modal(modal, cx));
            }
        }
        result
    }
}

#[cfg(test)]
mod inventory_tests {
    use super::*;

    fn group(name: &str, parent: Option<&str>) -> HostGroup {
        HostGroup::new(name, None, None, &[])
            .unwrap()
            .with_parent_group(parent.map(str::to_owned))
    }

    fn saved_host(id: i64, name: &str, group: Option<&str>, tag: &str) -> SavedHost {
        SavedHost {
            id,
            name: name.into(),
            destination: SshDestination::new("192.0.2.1", "operator", 22).unwrap(),
            group_name: group.map(str::to_owned),
            tags: vec![tag.into()],
            jump_host: None,
            startup_snippet_id: None,
            protocol: "ssh".into(),
            protocol_config: None,
            identity_id: None,
            auth_dependency_unresolved: false,
            unresolved_identity_name: None,
        }
    }

    #[test]
    fn hosts_path_bar_lists_real_ancestors_and_preserves_navigation_keys() {
        let groups = [
            group("Lab", None),
            group("Lab / ESXi", Some("Lab")),
            group("Lab / ESXi / Nested", Some("Lab / ESXi")),
            group("Unrelated / Root", None),
            group("Dangling / Standalone", Some("Dangling")),
            group("Cycle A", Some("Cycle B")),
            group("Cycle B", Some("Cycle A")),
        ];
        let tree = GroupTree::new(&groups);
        assert_eq!(
            tree.path("Lab / ESXi / Nested"),
            [
                ("Lab", "Lab"),
                ("Lab / ESXi", "ESXi"),
                ("Lab / ESXi / Nested", "Nested")
            ]
        );
        for name in [
            "Unrelated / Root",
            "Dangling / Standalone",
            "Cycle A",
            "Legacy group",
        ] {
            assert_eq!(tree.path(name), [(name, name)]);
        }
    }

    #[test]
    fn subgroup_labels_hide_only_the_verified_parent_prefix() {
        let groups = [
            group("Lab", None),
            group("Lab / ESXi 1", Some("Lab")),
            group("Lab / ESXi 1 / Nested", Some("Lab / ESXi 1")),
            group("Lab / A / B", Some("Lab")),
            group("Lab2 / Elsewhere", Some("Lab")),
            group("Lab / Unrelated root", None),
        ];
        let display: Vec<_> = groups
            .iter()
            .map(|group| subgroup_display_name(&group.name, group.parent_group.as_deref()))
            .collect();
        assert_eq!(
            display,
            [
                "Lab",
                "ESXi 1",
                "Nested",
                "A / B",
                "Lab2 / Elsewhere",
                "Lab / Unrelated root"
            ]
        );
        let tree = GroupTree::new(&groups);
        let host = saved_host(1, "vm", Some("Lab / ESXi 1"), "ops");
        let members = [host];
        let scope = tree.subtree("Lab / ESXi 1");
        assert_eq!(
            visible_inventory_hosts(&members, Some(&scope), None, "").len(),
            1
        );
        assert!(
            visible_inventory_hosts(&members, Some(&tree.subtree("ESXi 1")), None, "").is_empty()
        );
    }

    #[test]
    fn inventory_hides_the_internal_inherited_login_marker() {
        let marker = shellumi_core::group::INHERITED_USERNAME;
        let mut host = saved_host(1, "switch", Some("Lab"), "ops");
        host.destination = SshDestination::new("192.0.2.1", marker, 22).unwrap();
        assert_eq!(inventory_login_label(marker), "Inherits group login");
        assert_eq!(inventory_endpoint(&host), "192.0.2.1:22 · Group login");
        assert!(visible_inventory_hosts(&[host], None, None, marker).is_empty());
    }

    #[test]
    fn parent_and_child_views_include_all_descendant_hosts_but_not_unrelated_hosts() {
        let groups = [
            group("Company", None),
            group("Production", Some("Company")),
            group("Network", Some("Production")),
            group("Switches", Some("Network")),
            group("Building A", Some("Switches")),
            group("Staging", None),
            group("Production Archive", None),
        ];
        let hosts = [
            saved_host(1, "gateway", Some("Production"), "ops"),
            saved_host(2, "router", Some("Network"), "ops"),
            saved_host(3, "access-switch", Some("Building A"), "ops"),
            saved_host(4, "staging-switch", Some("Staging"), "ops"),
            saved_host(5, "ungrouped-switch", None, "ops"),
            saved_host(6, "backup-switch", Some("Production Archive"), "ops"),
            saved_host(7, "lab-switch", Some("Switches"), "lab"),
        ];
        let tree = GroupTree::new(&groups);
        let ids = |root: Option<&str>, tag: Option<&str>, query: &str| {
            let scope = root.map(|name| tree.subtree(name));
            visible_inventory_hosts(&hosts, scope.as_ref(), tag, query)
                .into_iter()
                .map(|host| host.id)
                .collect::<Vec<_>>()
        };
        assert_eq!(ids(Some("Company"), None, ""), vec![1, 2, 3, 7]);
        assert_eq!(ids(Some("Production"), None, ""), vec![1, 2, 3, 7]);
        assert_eq!(ids(Some("Switches"), None, ""), vec![3, 7]);
        assert_eq!(ids(Some("Production"), Some("ops"), "switch"), vec![3]);
        assert_eq!(ids(Some("Production"), None, "building a"), vec![3]);
        assert_eq!(ids(None, None, ""), vec![1, 2, 3, 4, 5, 6, 7]);
        assert!(ids(Some("missing"), None, "").is_empty());
    }

    #[test]
    fn subgroup_indicator_requires_a_child_group_even_when_the_child_is_empty() {
        let groups = [
            group("Company", None),
            group("Production", Some("Company")),
            group("Empty child", Some("Production")),
            group("Standalone", None),
        ];
        let tree = GroupTree::new(&groups);

        assert!(tree.has_subgroups("Company"));
        assert!(tree.has_subgroups("Production"));
        assert!(!tree.has_subgroups("Empty child"));
        assert!(!tree.has_subgroups("Standalone"));
        assert!(!tree.has_subgroups("Host-only legacy group"));
    }

    #[test]
    fn legacy_direct_members_still_work_and_cycles_terminate() {
        let groups = [
            group("A", Some("B")),
            group("B", Some("A")),
            group("C", None),
        ];
        let tree = GroupTree::new(&groups);
        assert_eq!(tree.subtree("A"), HashSet::from(["A", "B"]));
        assert_eq!(tree.subtree("legacy"), HashSet::from(["legacy"]));
    }
}
