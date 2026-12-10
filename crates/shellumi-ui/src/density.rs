//! View-local UI density. An inspector never changes the sizing of other views.
use std::cell::Cell;

use gpui::{
    px, AnyElement, App, Bounds, Element, ElementId, GlobalElementId, InspectorElementId,
    IntoElement, LayoutId, Pixels, Window,
};

thread_local! { static COMPACT: Cell<bool> = const { Cell::new(false) }; }

pub fn is_compact() -> bool {
    COMPACT.get()
}

pub fn compact_scope<R>(f: impl FnOnce() -> R) -> R {
    struct Restore(bool);
    impl Drop for Restore {
        fn drop(&mut self) {
            COMPACT.set(self.0);
        }
    }
    let _restore = Restore(COMPACT.replace(true));
    f()
}

pub fn inspector_density(child: impl IntoElement) -> CompactElement {
    CompactElement(child.into_any_element())
}

pub struct CompactElement(AnyElement);
impl IntoElement for CompactElement {
    type Element = Self;
    fn into_element(self) -> Self {
        self
    }
}
impl Element for CompactElement {
    type RequestLayoutState = ();
    type PrepaintState = ();

    fn id(&self) -> Option<ElementId> {
        None
    }
    fn source_location(&self) -> Option<&'static std::panic::Location<'static>> {
        None
    }

    fn request_layout(
        &mut self,
        _: Option<&GlobalElementId>,
        _: Option<&InspectorElementId>,
        window: &mut Window,
        cx: &mut App,
    ) -> (LayoutId, ()) {
        let rem = window.rem_size() * 0.9;
        (
            compact_scope(|| {
                window.with_rem_size(Some(rem), |window| self.0.request_layout(window, cx))
            }),
            (),
        )
    }
    fn prepaint(
        &mut self,
        _: Option<&GlobalElementId>,
        _: Option<&InspectorElementId>,
        _: Bounds<Pixels>,
        _: &mut (),
        window: &mut Window,
        cx: &mut App,
    ) {
        let rem = window.rem_size() * 0.9;
        compact_scope(|| window.with_rem_size(Some(rem), |window| self.0.prepaint(window, cx)));
    }
    fn paint(
        &mut self,
        _: Option<&GlobalElementId>,
        _: Option<&InspectorElementId>,
        _: Bounds<Pixels>,
        _: &mut (),
        _: &mut (),
        window: &mut Window,
        cx: &mut App,
    ) {
        let rem = window.rem_size() * 0.9;
        compact_scope(|| window.with_rem_size(Some(rem), |window| self.0.paint(window, cx)));
    }
}

/// Shared field and combo height across Input, ComboBox and its menu anchor.
pub fn field_height(default: f32) -> f32 {
    if is_compact() {
        28.0
    } else {
        default
    }
}

pub fn input_text_size() -> Pixels {
    px(if is_compact() { 12.0 } else { 13.0 })
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn compact_density_is_scoped_and_restores_the_normal_metrics() {
        assert!(!is_compact());
        compact_scope(|| {
            assert_eq!(field_height(34.0), 28.0);
            compact_scope(|| assert!(is_compact()));
            assert!(is_compact());
        });
        assert_eq!(field_height(34.0), 34.0);
        assert!(!is_compact());
    }
}
