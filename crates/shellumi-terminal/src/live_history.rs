//! Bounded, display-only history metadata carried separately from terminal output.
use std::borrow::Cow;

use base64::{engine::general_purpose::STANDARD, Engine};

const PREFIX: &[u8] = b"\x1b]133;ShellumiHistory;";
const MAX_FRAME: usize = 44 * 1024;
pub(super) const MAX_ENTRIES: usize = 100;

#[derive(Default)]
pub(super) struct HistoryFrames {
    prefix_len: usize,
    frame: Option<Vec<u8>>,
    overflow: bool,
}

impl HistoryFrames {
    /// Keep complete and partial private frames out of screen output, recordings,
    /// and collaboration traffic. A damaged frame can resync at the next escape.
    pub(super) fn separate<'a>(&mut self, bytes: &'a [u8]) -> (Cow<'a, [u8]>, Option<Vec<u8>>) {
        if self.prefix_len == 0 && self.frame.is_none() && !bytes.contains(&PREFIX[0]) {
            return (Cow::Borrowed(bytes), None);
        }
        let mut output = Vec::with_capacity(bytes.len());
        let mut latest = None;
        for &byte in bytes {
            if let Some(frame) = self.frame.as_mut() {
                match byte {
                    7 => {
                        let frame = self.frame.take();
                        if !self.overflow {
                            latest = frame;
                        }
                        self.overflow = false;
                        continue;
                    }
                    b';' | b'+' | b'/' | b'=' | b'0'..=b'9' | b'A'..=b'Z' | b'a'..=b'z' => {
                        if frame.len() < MAX_FRAME {
                            frame.push(byte);
                        } else {
                            self.overflow = true;
                        }
                        continue;
                    }
                    _ => {
                        self.frame = None;
                        self.overflow = false;
                        // Revisit ESC as the start of the next terminal sequence, or
                        // keep ordinary output after a malformed frame.
                    }
                }
            }
            if byte == PREFIX[self.prefix_len] {
                self.prefix_len += 1;
                if self.prefix_len == PREFIX.len() {
                    self.prefix_len = 0;
                    self.frame = Some(Vec::new());
                }
            } else {
                output.extend_from_slice(&PREFIX[..self.prefix_len]);
                self.prefix_len = usize::from(byte == PREFIX[0]);
                if self.prefix_len == 0 {
                    output.push(byte);
                }
            }
        }
        (Cow::Owned(output), latest)
    }
}

pub(super) fn decode_history(frame: &[u8], expected_scope: u64) -> Option<Vec<String>> {
    let frame = std::str::from_utf8(frame).ok()?;
    let (scope, payload) = frame.split_once(';')?;
    if scope.parse::<u64>().ok()? != expected_scope {
        return None;
    }
    let bytes = STANDARD.decode(payload).ok()?;
    let history = String::from_utf8_lossy(&bytes);
    let mut entries: Vec<String> = Vec::new();
    for line in history.lines() {
        let header = line
            .starts_with(' ')
            .then(|| line.trim_start().split_once("  "))
            .flatten()
            .filter(|(number, _)| !number.is_empty() && number.bytes().all(|b| b.is_ascii_digit()));
        if let Some((_, command)) = header {
            if entries.len() == MAX_ENTRIES {
                entries.remove(0);
            }
            entries.push(safe_line(command, 512));
        } else if let Some(entry) = entries.last_mut() {
            let remaining = 512_usize.saturating_sub(entry.chars().count() + 1);
            if remaining > 0 {
                entry.push('\n');
                entry.push_str(&safe_line(line, remaining));
            }
        }
    }
    entries.retain(|entry| !matches!(entry.trim(), "" | "shellumi-history"));
    Some(entries)
}

fn safe_line(line: &str, limit: usize) -> String {
    line.chars()
        .filter(|ch| !ch.is_control() || *ch == '\t')
        .take(limit)
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rejects_other_shells_and_malformed_frames_without_rewriting_commands() {
        let native =
            "  7  printf '%s;%s' one two\n  8  echo live\ncontinuation\n  9  shellumi-history\n";
        let frame = format!("12;{}", STANDARD.encode(native));
        assert_eq!(
            decode_history(frame.as_bytes(), 12).unwrap(),
            ["printf '%s;%s' one two", "echo live\ncontinuation"]
        );
        assert!(decode_history(frame.as_bytes(), 13).is_none());
        assert!(decode_history(b"12;invalid!", 12).is_none());
        assert_eq!(decode_history(b"12;", 12).unwrap(), Vec::<String>::new());
    }

    #[test]
    fn strips_fragmented_history_but_preserves_other_terminal_sequences() {
        let mut frames = HistoryFrames::default();
        let input =
            b"before\x1b[1m\x1b]133;ShellumiHistory;12;YQ==\x07after\x1b]7;file://host/a\x07";
        let mut output = Vec::new();
        let mut seen = None;
        for byte in input {
            let (bytes, frame) = frames.separate(std::slice::from_ref(byte));
            output.extend_from_slice(&bytes);
            if frame.is_some() {
                seen = frame;
            }
        }
        assert_eq!(output, b"before\x1b[1mafter\x1b]7;file://host/a\x07");
        assert_eq!(seen.unwrap(), b"12;YQ==");
    }

    #[test]
    fn oversized_frame_is_discarded_and_filter_resumes() {
        let mut frames = HistoryFrames::default();
        assert!(frames.separate(PREFIX).0.is_empty());
        assert!(frames.separate(&vec![b'a'; MAX_FRAME + 1]).0.is_empty());
        let (output, frame) = frames.separate(b"\x07yes");
        assert_eq!(&*output, b"yes");
        assert!(frame.is_none());
    }
}
