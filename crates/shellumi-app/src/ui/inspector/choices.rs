//! Compact single-choice controls that leave draft mutations in each inspector.

use std::rc::Rc;

use gpui::{
    prelude::*, App, Context, FocusHandle, IntoElement, KeyDownEvent, RenderOnce, WeakEntity,
    Window,
};
use shellumi_ui::components::segmented_control::{
    segment, segment_navigation, segmented_group, SegmentSize,
};

use crate::Shellumi;

type Change<T> = Rc<dyn Fn(&mut Shellumi, T, &mut Context<Shellumi>)>;

#[derive(IntoElement)]
struct InspectorSegments<T: Copy + PartialEq + 'static> {
    id: &'static str,
    options: Vec<(T, &'static str)>,
    selected: Option<T>,
    app: WeakEntity<Shellumi>,
    change: Change<T>,
}

pub(in crate::ui) fn compact_choices<T: Copy + PartialEq + 'static>(
    id: &'static str,
    options: impl IntoIterator<Item = (T, &'static str)>,
    selected: Option<T>,
    cx: &Context<Shellumi>,
    change: impl Fn(&mut Shellumi, T, &mut Context<Shellumi>) + 'static,
) -> impl IntoElement {
    InspectorSegments {
        id,
        options: options.into_iter().collect(),
        selected,
        app: cx.entity().downgrade(),
        change: Rc::new(change),
    }
}

impl<T: Copy + PartialEq + 'static> RenderOnce for InspectorSegments<T> {
    fn render(self, window: &mut Window, cx: &mut App) -> impl IntoElement {
        let options = Rc::new(self.options);
        let count = options.len();
        let handles = window.use_keyed_state(self.id, cx, |_, _| Vec::<FocusHandle>::new());
        let focus = handles.update(cx, |handles, cx| {
            handles.resize_with(count, || cx.focus_handle().tab_stop(true));
            handles.clone()
        });
        let focus = Rc::new(focus);
        let mut group = segmented_group(self.id, SegmentSize::Compact);
        let selected = self.selected;
        for (index, (value, label)) in options.iter().copied().enumerate() {
            let app = self.app.clone();
            let change = self.change.clone();
            let key_app = self.app.clone();
            let key_change = self.change.clone();
            let key_options = options.clone();
            let key_focus = focus.clone();
            group = group.child(
                segment(
                    ("inspector-segment", index),
                    label,
                    SegmentSize::Compact,
                    self.selected == Some(value),
                    index == 0,
                    true,
                    &focus[index],
                )
                .on_click(move |_, _, cx| {
                    if selected != Some(value) {
                        let _ = app.update(cx, |app, cx| change(app, value, cx));
                    }
                })
                .on_key_down(move |event: &KeyDownEvent, window, cx| {
                    if event.keystroke.modifiers.modified() {
                        return;
                    }
                    if let Some(index) = segment_navigation(index, count, &event.keystroke.key) {
                        key_focus[index].focus(window);
                        let value = key_options[index].0;
                        if selected != Some(value) {
                            let _ = key_app.update(cx, |app, cx| key_change(app, value, cx));
                        }
                        cx.stop_propagation();
                    }
                }),
            );
        }
        group
    }
}
