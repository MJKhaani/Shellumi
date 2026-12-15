//! Presentation-only terminal palette. TrueColor and the 256-color cube are preserved.
use shellumi_storage::desktop::TerminalTheme;
use shellumi_terminal::Color;

#[derive(Clone, Copy)]
pub(crate) struct Palette {
    pub background: u32,
    pub foreground: u32,
    pub cursor: u32,
    pub ansi: [u32; 16],
}

impl Default for Palette {
    fn default() -> Self {
        Self::from(TerminalTheme::Shellumi)
    }
}

impl From<TerminalTheme> for Palette {
    fn from(theme: TerminalTheme) -> Self {
        match theme {
            TerminalTheme::Shellumi => Self {
                background: 0x0c0f13,
                foreground: 0xf5f5f7,
                cursor: 0x38bdf8,
                ansi: [
                    0x000000, 0xcd3131, 0x0dbc79, 0xe5e510, 0x2472c8, 0xbc3fbc, 0x11a8cd, 0xe5e5e5,
                    0x666666, 0xf14c4c, 0x23d18b, 0xf5f543, 0x3b8eea, 0xd670d6, 0x29b8db, 0xffffff,
                ],
            },
            TerminalTheme::Dracula => Self {
                background: 0x282a36,
                foreground: 0xf8f8f2,
                cursor: 0xf8f8f2,
                ansi: [
                    0x21222c, 0xff5555, 0x50fa7b, 0xf1fa8c, 0xbd93f9, 0xff79c6, 0x8be9fd, 0xf8f8f2,
                    0x6272a4, 0xff6e6e, 0x69ff94, 0xffffa5, 0xd6acff, 0xff92df, 0xa4ffff, 0xffffff,
                ],
            },
            TerminalTheme::Nord => Self {
                background: 0x2e3440,
                foreground: 0xd8dee9,
                cursor: 0x88c0d0,
                ansi: [
                    0x3b4252, 0xbf616a, 0xa3be8c, 0xebcb8b, 0x81a1c1, 0xb48ead, 0x88c0d0, 0xe5e9f0,
                    0x4c566a, 0xbf616a, 0xa3be8c, 0xebcb8b, 0x81a1c1, 0xb48ead, 0x8fbcbb, 0xeceff4,
                ],
            },
            TerminalTheme::SolarizedDark | TerminalTheme::SolarizedLight => {
                let light = theme == TerminalTheme::SolarizedLight;
                Self {
                    background: if light { 0xfdf6e3 } else { 0x002b36 },
                    foreground: if light { 0x586e75 } else { 0x93a1a1 },
                    cursor: if light { 0x586e75 } else { 0x93a1a1 },
                    ansi: [
                        0x073642, 0xdc322f, 0x859900, 0xb58900, 0x268bd2, 0xd33682, 0x2aa198,
                        0xeee8d5, 0x002b36, 0xcb4b16, 0x586e75, 0x657b83, 0x839496, 0x6c71c4,
                        0x93a1a1, 0xfdf6e3,
                    ],
                }
            }
            authored => {
                let colors = authored.authored_colors().unwrap_or_else(|| {
                    unreachable!("every non-legacy built-in has authored palette data")
                });
                Self {
                    background: colors.background,
                    foreground: colors.foreground,
                    cursor: colors.cursor,
                    ansi: colors.ansi,
                }
            }
        }
    }
}

impl Palette {
    pub fn resolve(self, color: Color, default: u32) -> u32 {
        match color {
            Color::Default => default,
            Color::Named(name) => self.ansi[name as usize],
            Color::Indexed(index @ 0..=15) => self.ansi[usize::from(index)],
            other => {
                let (r, g, b) = other.to_rgb((0, 0, 0));
                (u32::from(r) << 16) | (u32::from(g) << 8) | u32::from(b)
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn palettes_remap_standard_colors_without_changing_truecolor() {
        let palette = Palette::from(TerminalTheme::Dracula);
        assert_eq!(
            palette.resolve(Color::Default, palette.foreground),
            0xf8f8f2
        );
        assert_eq!(palette.resolve(Color::Indexed(1), 0), 0xff5555);
        assert_eq!(palette.resolve(Color::Rgb(1, 2, 3), 0), 0x010203);
        assert_eq!(palette.resolve(Color::Indexed(196), 0), 0xff0000);
        assert_ne!(
            Palette::from(TerminalTheme::SolarizedLight).background,
            Palette::from(TerminalTheme::SolarizedDark).background
        );
    }
}
