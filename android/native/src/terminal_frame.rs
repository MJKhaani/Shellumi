//! Android-only projection of the shared terminal emulator. Never use raw OSC text as platform actions.
use serde::Serialize;
use shellumi_terminal::{Color, StyledSpan, Terminal};

const FG: (u8, u8, u8) = (220, 233, 230);
const BG: (u8, u8, u8) = (9, 15, 20);
const HISTORY: usize = 100;

#[derive(Clone, Serialize)]
pub(crate) struct Span {
    text: String,
    fg: u32,
    bg: u32,
    bold: bool,
    italic: bool,
    underline: bool,
    strike: bool,
    dim: bool,
}

fn argb(color: Color, default: (u8, u8, u8)) -> u32 {
    let (r, g, b) = color.to_rgb(default);
    0xff000000 | (u32::from(r) << 16) | (u32::from(g) << 8) | u32::from(b)
}

impl From<StyledSpan> for Span {
    fn from(span: StyledSpan) -> Self {
        // The shared renderer already swaps inverse colors and masks hidden characters.
        let (fg, bg) = if span.attrs.inverse {
            (BG, FG)
        } else {
            (FG, BG)
        };
        Self {
            text: span.text.chars().take(4096).collect(),
            fg: argb(span.fg, fg),
            bg: argb(span.bg, bg),
            bold: span.attrs.bold,
            italic: span.attrs.italic,
            underline: span.attrs.underline,
            strike: span.attrs.strikethrough,
            dim: span.attrs.dim,
        }
    }
}

#[derive(Clone, Serialize)]
pub(crate) struct Frame {
    rows: Vec<Vec<Span>>,
    history: Vec<Vec<Span>>,
    cursor_row: usize,
    cursor_col: usize,
    cursor_visible: bool,
    cols: usize,
}

impl Frame {
    pub(crate) fn capture(terminal: &Terminal) -> Self {
        let grid = terminal.grid();
        let cursor = grid.cursor();
        let map = |spans: Option<Vec<StyledSpan>>| {
            spans
                .unwrap_or_default()
                .into_iter()
                .map(Span::from)
                .collect()
        };
        let count = grid.scrollback_count();
        Self {
            rows: (0..grid.rows()).map(|r| map(grid.row_spans(r))).collect(),
            history: (count.saturating_sub(HISTORY)..count)
                .map(|r| map(grid.scrollback_row_spans(r)))
                .collect(),
            cursor_row: cursor.row,
            cursor_col: cursor.col,
            cursor_visible: cursor.visible,
            cols: grid.cols(),
        }
    }
}

/// Encode keys against live DECCKM state, with xterm Ctrl/Alt modifiers.
pub(crate) fn encode_key(name: &str, mods: u8, application_cursor: bool) -> Vec<u8> {
    let ctrl = mods & 1 != 0;
    let alt = mods & 2 != 0;
    let suffix = match name {
        "up" => Some('A'),
        "down" => Some('B'),
        "right" => Some('C'),
        "left" => Some('D'),
        "home" => Some('H'),
        "end" => Some('F'),
        _ => None,
    };
    if let Some(suffix) = suffix {
        if mods != 0 {
            return format!(
                "\x1b[1;{}{suffix}",
                1 + if alt { 2 } else { 0 } + if ctrl { 4 } else { 0 }
            )
            .into_bytes();
        }
        return format!("\x1b{}{suffix}", if application_cursor { 'O' } else { '[' }).into_bytes();
    }
    let mut bytes = match name {
        "esc" => vec![27],
        "tab" => vec![9],
        "enter" => vec![13],
        "backspace" => vec![127],
        "delete" => b"\x1b[3~".to_vec(),
        "pgup" => b"\x1b[5~".to_vec(),
        "pgdn" => b"\x1b[6~".to_vec(),
        "f1" => b"\x1bOP".to_vec(),
        "f2" => b"\x1bOQ".to_vec(),
        "f3" => b"\x1bOR".to_vec(),
        "f4" => b"\x1bOS".to_vec(),
        s if s.len() == 1 => {
            let b = s.as_bytes()[0];
            if ctrl {
                match b {
                    b'a'..=b'z' | b'A'..=b'Z' | b'['..=b'_' => vec![b & 0x1f],
                    b' ' | b'@' => vec![0],
                    b'?' => vec![127],
                    _ => return Vec::new(),
                }
            } else {
                vec![b]
            }
        }
        _ => return Vec::new(),
    };
    if alt {
        bytes.insert(0, 27);
    }
    bytes
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn cursor_keys_follow_application_mode_and_modifiers() {
        assert_eq!(encode_key("up", 0, false), b"\x1b[A");
        assert_eq!(encode_key("up", 0, true), b"\x1bOA");
        assert_eq!(encode_key("left", 3, true), b"\x1b[1;7D");
        assert_eq!(encode_key("c", 1, false), [3]);
        assert_eq!(encode_key("x", 2, false), [27, b'x']);
        assert!(encode_key("invalid", 0, false).is_empty());
    }
    #[test]
    fn captures_color_cursor_and_masks_hidden_text() {
        let mut term = Terminal::new(4, 20);
        term.process_bytes(b"\x1b[31mred\x1b[0m\x1b[8msecret\x1b[0m");
        let frame = Frame::capture(&term);
        assert_eq!(frame.rows[0][0].text, "red");
        assert_eq!(frame.rows[0][0].fg, 0xffcd3131);
        assert_eq!(frame.cursor_col, 9);
        assert!(!serde_json::to_string(&frame).unwrap().contains("secret"));
    }
}
