//! Workspace split sizing. Every divider acts only on its own two subtrees.
use crate::{
    theme::{rgb, MacTheme},
    Shellumi, SplitDirection, SplitNode,
};
use gpui::{
    div, prelude::*, px, AnyElement, App, Bounds, CursorStyle, Div, MouseButton, Pixels, Point,
    WeakEntity, Window,
};
use std::{cell::Cell, collections::HashMap, rc::Rc};

const DIVIDER_HIT_AREA: f32 = 8.;
const MIN_RATIO: f32 = 0.15;
const MAX_RATIO: f32 = 1. - MIN_RATIO;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Divider {
    tab: u64,
    direction: SplitDirection,
    first: u64,
    second: u64,
}

impl SplitNode {
    fn leading_pane(&self) -> u64 {
        match self {
            Self::Leaf(id) => *id,
            Self::Split { first, .. } => first.leading_pane(),
        }
    }

    fn divider(&self, tab: u64) -> Option<Divider> {
        let Self::Split {
            direction,
            first,
            second,
            ..
        } = self
        else {
            return None;
        };
        Some(Divider {
            tab,
            direction: *direction,
            first: first.leading_pane(),
            second: second.leading_pane(),
        })
    }

    fn move_divider(&mut self, divider: Divider, next: f32) -> bool {
        let matches = self.divider(divider.tab) == Some(divider);
        let Self::Split {
            ratio,
            first,
            second,
            ..
        } = self
        else {
            return false;
        };
        if matches {
            if (*ratio - next).abs() < 0.000_1 {
                return false;
            }
            *ratio = next;
            true
        } else {
            first.move_divider(divider, next) || second.move_divider(divider, next)
        }
    }
}

#[derive(Clone, Copy)]
struct DividerBounds {
    first: Bounds<Pixels>,
    bar: Bounds<Pixels>,
    second: Bounds<Pixels>,
}

impl DividerBounds {
    fn ratio(self, direction: SplitDirection, pointer: Point<Pixels>) -> Option<f32> {
        let (position, start, thickness, usable, preferred_min) = match direction {
            SplitDirection::Horizontal => (
                pointer.y,
                self.first.top(),
                self.bar.size.height,
                self.first.size.height + self.second.size.height,
                72.,
            ),
            SplitDirection::Vertical | SplitDirection::Grid => (
                pointer.x,
                self.first.left(),
                self.bar.size.width,
                self.first.size.width + self.second.size.width,
                128.,
            ),
        };
        let usable = f32::from(usable);
        if usable <= 1. || !usable.is_finite() {
            return None;
        }
        let min = (preferred_min / usable).clamp(MIN_RATIO, 0.40);
        let ratio = f32::from(position - start - thickness * 0.5) / usable;
        ratio.is_finite().then(|| ratio.clamp(min, 1. - min))
    }
}

struct DividerDragPreview;

impl Render for DividerDragPreview {
    fn render(&mut self, _: &mut Window, _: &mut gpui::Context<Self>) -> impl IntoElement {
        // The live divider is the preview. Never cover either terminal with a drag ghost.
        div().size(px(0.))
    }
}

fn resize(
    app: &WeakEntity<Shellumi>,
    divider: Divider,
    geometry: &Cell<Option<DividerBounds>>,
    position: Point<Pixels>,
    cx: &mut App,
) {
    let Some(ratio) = geometry
        .get()
        .and_then(|b| b.ratio(divider.direction, position))
    else {
        return;
    };
    let _ = app.update(cx, |app, cx| apply_resize(app, divider, ratio, cx));
}

fn apply_resize(
    app: &mut Shellumi,
    divider: Divider,
    ratio: f32,
    cx: &mut gpui::Context<Shellumi>,
) {
    if app.page.is_some() || app.unlock_vault_modal.is_some() {
        return;
    }
    let Some(tab) = app.active_tab_idx.and_then(|idx| app.tabs.get_mut(idx)) else {
        return;
    };
    if tab.id != divider.tab
        || tab
            .panes
            .iter()
            .any(|pane| pane.vault_id != app.active_vault_id)
    {
        return;
    }
    if let Some(tree) = &mut tab.layout_tree {
        if tree.move_divider(divider, ratio) {
            // Only a user resize converts a preset grid into a custom layout.
            if tab.split == Some(SplitDirection::Grid) {
                tab.split = None;
            }
            cx.notify();
        }
    }
}

#[cfg(feature = "monitoring-acceptance")]
pub(crate) fn resize_fixture_divider(
    app: &mut Shellumi,
    leading_panes: [usize; 2],
    direction: SplitDirection,
    next: f32,
    cx: &mut gpui::Context<Shellumi>,
) {
    let tab = &app.tabs[app.active_tab_idx.unwrap()];
    let divider = Divider {
        tab: tab.id,
        direction,
        first: tab.panes[leading_panes[0]].id,
        second: tab.panes[leading_panes[1]].id,
    };
    apply_resize(app, divider, next, cx);
}

fn weighted_child(weight: f32, horizontal_bar: bool, child: AnyElement) -> Div {
    let mut el = div()
        .min_h_0()
        .min_w_0()
        .flex()
        .overflow_hidden()
        .flex_basis(px(0.));
    el.style().flex_grow = Some(weight);
    if horizontal_bar {
        el.w_full().child(child)
    } else {
        el.h_full().child(child)
    }
}

pub(crate) fn render_split_tree(
    tab: u64,
    node: &SplitNode,
    panes: &mut HashMap<u64, AnyElement>,
    app: &WeakEntity<Shellumi>,
) -> AnyElement {
    let SplitNode::Split {
        ratio,
        first,
        second,
        ..
    } = node
    else {
        return panes
            .remove(&node.leading_pane())
            .unwrap_or_else(|| div().flex_1().into_any_element());
    };
    let key = node.divider(tab).expect("split node has a divider");
    let horizontal_bar = key.direction == SplitDirection::Horizontal;
    let ratio = ratio.clamp(MIN_RATIO, MAX_RATIO);
    let geometry = Rc::new(Cell::new(None));
    let start = geometry.clone();
    let moving = geometry.clone();
    let start_app = app.clone();
    let moving_app = app.clone();
    let line = div()
        .bg(rgb(MacTheme::BORDER))
        .group_hover("workspace-divider", |el| el.bg(rgb(MacTheme::ACCENT_BLUE)));
    let bar = div()
        .id(("workspace-divider", key.second))
        .group("workspace-divider")
        .occlude()
        .flex_shrink_0()
        .flex()
        .items_center()
        .justify_center()
        .cursor(if horizontal_bar {
            CursorStyle::ResizeUpDown
        } else {
            CursorStyle::ResizeLeftRight
        })
        .on_drag(key, move |key, _, window, cx| {
            resize(&start_app, *key, &start, window.mouse_position(), cx);
            cx.new(|_| DividerDragPreview)
        })
        .on_drag_move::<Divider>(move |event, _, cx| {
            if event.drag(cx) == &key && event.event.pressed_button == Some(MouseButton::Left) {
                resize(&moving_app, key, &moving, event.event.position, cx);
                cx.stop_propagation();
            }
        });
    let (parent, bar) = if horizontal_bar {
        (
            div().flex_col(),
            bar.w_full()
                .h(px(DIVIDER_HIT_AREA))
                .child(line.w_full().h(px(2.))),
        )
    } else {
        (
            div().flex_row(),
            bar.h_full()
                .w(px(DIVIDER_HIT_AREA))
                .child(line.h_full().w(px(2.))),
        )
    };
    parent
        .flex()
        .flex_1()
        .min_h_0()
        .min_w_0()
        .child(weighted_child(
            ratio,
            horizontal_bar,
            render_split_tree(tab, first, panes, app),
        ))
        .child(bar)
        .child(weighted_child(
            1. - ratio,
            horizontal_bar,
            render_split_tree(tab, second, panes, app),
        ))
        .on_children_prepainted(move |children, _, _| {
            geometry.set(if let [first, bar, second] = children.as_slice() {
                Some(DividerBounds {
                    first: *first,
                    bar: *bar,
                    second: *second,
                })
            } else {
                None
            });
        })
        .into_any_element()
}

#[cfg(test)]
mod tests {
    use super::*;
    use gpui::{point, size};

    #[test]
    fn dragging_uses_the_nested_split_bounds_and_clamps_both_panes() {
        let bounds = DividerBounds {
            first: Bounds::new(point(px(200.), px(100.)), size(px(300.), px(200.))),
            bar: Bounds::new(point(px(500.), px(100.)), size(px(8.), px(200.))),
            second: Bounds::new(point(px(508.), px(100.)), size(px(300.), px(200.))),
        };
        let move_to = |x| {
            bounds
                .ratio(SplitDirection::Vertical, point(px(x), px(140.)))
                .unwrap()
        };
        assert_eq!(move_to(504.), 0.5);
        assert_eq!(move_to(604.), 2. / 3.);
        assert_eq!(move_to(10.), 128. / 600.);
        assert_eq!(move_to(900.), 1. - 128. / 600.);
    }

    #[test]
    fn nested_divider_does_not_resize_ancestor_and_saved_tree_keeps_ratio() {
        let ids = [10, 20, 30, 40];
        let mut tree = SplitNode::from_panes(&ids, Some(SplitDirection::Grid)).unwrap();
        let key = Divider {
            tab: 1,
            direction: SplitDirection::Vertical,
            first: 30,
            second: 40,
        };
        assert!(tree.move_divider(key, 0.66));
        let SplitNode::Split { ratio, second, .. } = &tree else {
            panic!("row split")
        };
        assert_eq!(*ratio, 0.5);
        assert!(matches!(&**second, SplitNode::Split { ratio, .. } if *ratio == 0.66));
        let portable = crate::actions::workspaces::capture_split_tree(&tree, &ids).unwrap();
        let encoded = portable.encode(ids.len()).unwrap();
        assert_eq!(
            shellumi_core::workspace::WorkspaceSplitTree::decode(&encoded, ids.len()).unwrap(),
            Some(portable)
        );
        assert!(!tree.move_divider(Divider { second: 50, ..key }, 0.2));
    }
}
