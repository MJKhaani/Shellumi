//! Embedded vector icons for controls. No system or terminal font is required.
use gpui::{canvas, div, prelude::*, px, Div};
use std::borrow::Cow;

macro_rules! action_icons {
    ($($name:ident => $key:literal, $outline:literal;)*) => {
        #[derive(Clone, Copy)]
        pub enum ActionIcon { $($name),* }

        impl ActionIcon {
            fn asset_path(self) -> &'static str {
                match self {
                    $(Self::$name => concat!("action-icons/", $key, ".svg"),)*
                }
            }
        }

        /// Resolve only the embedded, canonical keys used by action buttons.
        pub fn load_asset(path: &str) -> Option<Cow<'static, [u8]>> {
            let svg = match path {
                $(concat!("action-icons/", $key, ".svg") => concat!(
                    r#"<svg xmlns="http://www.w3.org/2000/svg" width="24" height="24" viewBox="0 0 24 24"><path fill="none" stroke="black" stroke-width="2" stroke-linejoin="round" stroke-linecap="round" d=""#,
                    $outline,
                    r#""/></svg>"#
                ),)*
                _ => return None,
            };
            Some(Cow::Borrowed(svg.as_bytes()))
        }

        #[cfg(test)]
        const ALL: &[ActionIcon] = &[$(ActionIcon::$name),*];
    }
}

action_icons! {
    Confirm => "confirm", "M4 12 9 17 20 6";
    Close => "close", "M6 6 18 18 M18 6 6 18";
    Back => "back", "M10 5 3 12 10 19 M3 12H21";
    Forward => "forward", "M14 5 21 12 14 19 M3 12H21";
    Edit => "edit", "M4 16 16 4 20 8 8 20H4Z M13 7 17 11";
    Trash => "trash", "M4 6H20 M9 6V3H15V6 M6 6L7 21H17L18 6 M10 10V17 M14 10V17";
    Folder => "folder", "M3 19V6H10L12 9H21V19Z";
    Play => "play", "M7 4 20 12 7 20Z";
    Stop => "stop", "M6 6H18V18H6Z";
    Refresh => "refresh", "M20 8A9 9 0 0 0 4 9 M20 3V8H15 M4 16A9 9 0 0 0 20 15 M4 21V16H9";
    Lock => "lock", "M5 11H19V21H5Z M8 11V7A4 4 0 0 1 16 7V11 M12 15V17";
    Link => "link", "M9 15 15 9 M8 17L6 19A4 4 0 0 1 1 14L6 9A4 4 0 0 1 11 9 M13 15A4 4 0 0 0 18 15L23 10A4 4 0 0 0 18 5L16 7";
    Paste => "paste", "M8 5H5V22H19V5H16 M8 4V8H16V4Z M8 13H16 M8 17H16";
    Add => "add", "M12 4V20 M4 12H20";
    Save => "save", "M4 3H16L21 8V21H3V3Z M7 3V9H15V3 M7 21V14H17V21";
    Key => "key", "M14 12A5 5 0 1 0 12 10L3 19V21H7V18H10V15Z M16 7H16.1";
    Terminal => "terminal", "M3 5H21V19H3Z M7 9 10 12 7 15 M13 15H17";
    People => "people", "M16 9A4 4 0 1 1 8 9A4 4 0 1 1 16 9 M4 20A8 7 0 0 1 20 20 M18 5A3 3 0 0 1 18 11 M20 14Q23 16 23 19";
    Help => "help", "M21 12A9 9 0 1 1 3 12A9 9 0 1 1 21 12 M9 9A3 3 0 0 1 15 9Q15 10 13 12L12 13 M12 17H12.1";
    Upload => "upload", "M4 15V20H20V15 M12 15V4 M7 9 12 4 17 9";
    Show => "show", "M2 12Q12 0 22 12Q12 24 2 12Z M15 12A3 3 0 1 1 9 12A3 3 0 1 1 15 12";
    Hide => "hide", "M3 3 21 21 M8 6Q15 3 22 12Q20 15 17 17 M13 18Q7 19 2 12L5 9";
    Left => "left", "M15 5 8 12 15 19";
    Right => "right", "M9 5 16 12 9 19";
    Down => "down", "M5 9 12 16 19 9";
    Up => "up", "M5 15 12 8 19 15";
}

impl ActionIcon {
    pub fn render(self) -> Div {
        let path = self.asset_path();
        div().flex_shrink_0().size(px(13.0)).child(
            canvas(
                |_, _, _| (),
                move |bounds, (), window, cx| {
                    // Match the enclosing button's effective foreground (including hover and disabled).
                    if let Err(error) = window.paint_svg(
                        bounds,
                        path.into(),
                        Default::default(),
                        window.text_style().color,
                        cx,
                    ) {
                        tracing::warn!(asset = path, %error, "Could not draw action icon");
                    }
                },
            )
            .size_full(),
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn all_button_icons_have_unique_bundled_vector_art() {
        let mut paths = std::collections::HashSet::new();
        for icon in ALL {
            let path = icon.asset_path();
            assert!(paths.insert(path));
            let art = load_asset(path).expect("action icon must not need a system font");
            let art = std::str::from_utf8(&art).expect("SVG must be UTF-8");
            assert!(art.starts_with("<svg ") && art.ends_with("</svg>"));
            assert!(art.contains("<path ") && !art.contains("<text"));
        }
        assert!(load_asset("action-icons/unknown.svg").is_none());
    }
}
