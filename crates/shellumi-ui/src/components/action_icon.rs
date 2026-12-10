//! Button-only glyphs from the bundled, renamed OFL icon font.
use gpui::{div, prelude::*, px, App, Div};
use std::borrow::Cow;

const FAMILY: &str = "Shellumi Action Icons";
const FONT: &[u8] = include_bytes!("../../fonts/ShellumiActionIcons.ttf");

pub fn register(app: &App) -> gpui::Result<()> {
    app.text_system().add_fonts(vec![Cow::Borrowed(FONT)])
}

#[derive(Clone, Copy)]
pub enum ActionIcon {
    Confirm,
    Close,
    Back,
    Forward,
    Edit,
    Trash,
    Folder,
    Play,
    Stop,
    Refresh,
    Lock,
    Link,
    Paste,
    Add,
    Save,
    Key,
    Terminal,
    People,
    Help,
    Upload,
    Show,
    Hide,
    Left,
    Right,
    Down,
    Up,
}

impl ActionIcon {
    pub fn render(self) -> Div {
        let glyph = match self {
            Self::Confirm => "\u{f00c}",
            Self::Close => "\u{f00d}",
            Self::Back => "\u{f060}",
            Self::Forward => "\u{f061}",
            Self::Edit => "\u{f044}",
            Self::Trash => "\u{f2ed}",
            Self::Folder => "\u{f07c}",
            Self::Play => "\u{f04b}",
            Self::Stop => "\u{f04d}",
            Self::Refresh => "\u{f021}",
            Self::Lock => "\u{f023}",
            Self::Link => "\u{f0c1}",
            Self::Paste => "\u{f0ea}",
            Self::Add => "\u{f067}",
            Self::Save => "\u{f0c7}",
            Self::Key => "\u{f084}",
            Self::Terminal => "\u{f120}",
            Self::People => "\u{f0c0}",
            Self::Help => "\u{f059}",
            Self::Upload => "\u{f093}",
            Self::Show => "\u{f06e}",
            Self::Hide => "\u{f070}",
            Self::Left => "\u{f053}",
            Self::Right => "\u{f054}",
            Self::Down => "\u{f078}",
            Self::Up => "\u{f077}",
        };
        div()
            .flex_shrink_0()
            .font_family(FAMILY)
            .font_weight(gpui::FontWeight::NORMAL)
            .text_size(px(11.0))
            .child(glyph)
    }
}
