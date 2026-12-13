//! Explicit reads from an already authenticated SSH pane. Never send the
//! history command or its output through the user's interactive terminal.
use super::{probe_output, request_current, CollectError, Scope};
use crate::{ui::terminal_tools::TerminalTool, Shellumi};
use gpui::Context;
use std::sync::{
    atomic::{AtomicBool, Ordering},
    Arc,
};

const FILE_LIMIT: usize = 32 * 1024;
const MAX_ENTRIES: usize = 100;
const MAX_ENTRY_CHARS: usize = 512;

// Do not start an interactive shell, source user files, accept user-supplied
// paths, or fall back to a different shell's history. If a host prepends
// startup output, the parser rejects it. All output is display-only.
const READ_HISTORY: &str = concat!(
    r#"sh -c 'PATH=/usr/bin:/bin; export PATH; case "${SHELL##*/}" in "#,
    r#"bash) file="$HOME/.bash_history"; kind=bash;; "#,
    r#"zsh) file="$HOME/.zsh_history"; kind=zsh;; "#,
    r#"*) printf "shellumi-history-v1 unsupported\n"; exit 0;; esac; "#,
    r#"case "$HOME" in /*) ;; *) exit 1;; esac; "#,
    r#"if [ ! -f "$file" ] || [ -L "$file" ] || [ ! -r "$file" ]; then "#,
    r#"printf "shellumi-history-v1 missing\n"; exit 0; fi; "#,
    r#"printf "shellumi-history-v1 %s\n" "$kind"; tail -c 32769 "$file"'"#,
);

#[derive(Debug, Eq, PartialEq)]
pub(crate) enum HostHistoryResult {
    Loading,
    Entries(Vec<String>),
    Notice(&'static str),
}

#[derive(Clone, Eq, PartialEq)]
struct HistoryScope {
    pane: u64,
    generation: u64,
    ssh: Scope,
}

pub(super) struct HostHistoryRequest {
    scope: HistoryScope,
    cancel: Arc<AtomicBool>,
    result: HostHistoryResult,
}

impl Drop for HostHistoryRequest {
    fn drop(&mut self) {
        self.cancel.store(true, Ordering::Relaxed);
    }
}

fn parse_history(output: &[u8]) -> HostHistoryResult {
    let Some(newline) = output.iter().position(|&byte| byte == b'\n') else {
        return HostHistoryResult::Notice("The host did not return recognizable shell history.");
    };
    let mut payload = &output[newline + 1..];
    let zsh = match &output[..newline] {
        b"shellumi-history-v1 bash" => false,
        b"shellumi-history-v1 zsh" => true,
        b"shellumi-history-v1 missing" => {
            return HostHistoryResult::Notice("The default history file is missing or unreadable.");
        }
        b"shellumi-history-v1 unsupported" => {
            return HostHistoryResult::Notice("Saved history supports Bash and Zsh login shells.");
        }
        _ => {
            return HostHistoryResult::Notice("The host did not return recognizable shell history.")
        }
    };
    if payload.len() > FILE_LIMIT {
        // The tail may begin mid-command or mid-character. Discard that line.
        payload = payload
            .iter()
            .position(|&byte| byte == b'\n')
            .map_or(&[][..], |end| &payload[end + 1..]);
    }
    let content = String::from_utf8_lossy(payload);
    let mut entries = Vec::new();
    for line in content.lines() {
        let line = if zsh {
            line.strip_prefix(": ")
                .and_then(|rest| rest.split_once(';'))
                .filter(|(metadata, _)| {
                    metadata
                        .split_once(':')
                        .is_some_and(|(epoch, duration)| digits(epoch) && digits(duration))
                })
                .map_or(line, |(_, command)| command)
        } else {
            // Bash timestamps are comment characters followed only by digits.
            if line.strip_prefix('#').is_some_and(digits) {
                continue;
            }
            line
        };
        let display: String = line
            .chars()
            .filter(|ch| {
                !ch.is_control() && !matches!(ch, '\u{202a}'..='\u{202e}' | '\u{2066}'..='\u{2069}')
            })
            .take(MAX_ENTRY_CHARS)
            .collect();
        if !display.trim().is_empty() {
            entries.push(display);
        }
    }
    HostHistoryResult::Entries(entries.into_iter().rev().take(MAX_ENTRIES).collect())
}

fn digits(value: &str) -> bool {
    !value.is_empty() && value.bytes().all(|byte| byte.is_ascii_digit())
}

fn failure(error: CollectError) -> &'static str {
    match error {
        CollectError::AdjunctBusy => "Another SSH request is running. Try again in a moment.",
        CollectError::AwaitingSsh => "Finish signing in to SSH, then try again.",
        CollectError::AdjunctRefused | CollectError::RemoteCommand => {
            "This host did not allow a separate SSH history read."
        }
        CollectError::Timeout => "Reading the host’s history timed out.",
        _ => "Could not read saved history from this SSH session.",
    }
}

impl Shellumi {
    fn host_history_scope(&self, pane_id: u64) -> Option<HistoryScope> {
        if !self.active_terminal_tools_available()
            || !self.terminal_tools_are_open()
            || self.terminal_tool != TerminalTool::History
        {
            return None;
        }
        let tab = self.active_tab_idx.and_then(|i| self.tabs.get(i))?;
        let pane = tab.panes.get(tab.active_pane_idx)?;
        if pane.id != pane_id
            || pane.protects_interactive_input()
            || tab.multiplayer.is_some()
            || tab.collab_state.is_some()
        {
            return None;
        }
        // Never use the metrics fallback that opens a second SSH login.
        self.terminal_resources
            .plans
            .get(&pane_id)?
            .socket
            .as_ref()?;
        Some(HistoryScope {
            pane: pane_id,
            generation: pane.session_generation,
            ssh: self.ssh_adjunct_scope(pane_id)?,
        })
    }

    pub(crate) fn can_read_host_history(&self, pane_id: u64) -> bool {
        self.host_history_scope(pane_id).is_some()
    }

    pub(crate) fn host_history_result(&self, pane_id: u64) -> Option<&HostHistoryResult> {
        let request = self.terminal_resources.history.as_ref()?;
        (self.host_history_scope(pane_id).as_ref() == Some(&request.scope))
            .then_some(&request.result)
    }

    pub(crate) fn prune_host_history(&mut self) {
        if self
            .terminal_resources
            .history
            .as_ref()
            .is_some_and(|request| {
                self.host_history_scope(request.scope.pane).as_ref() != Some(&request.scope)
            })
        {
            self.terminal_resources.history = None;
        }
    }

    pub(crate) fn read_host_history(&mut self, pane_id: u64, cx: &mut Context<Self>) {
        let Some(scope) = self.host_history_scope(pane_id) else {
            return;
        };
        if matches!(
            self.host_history_result(pane_id),
            Some(HostHistoryResult::Loading)
        ) {
            return;
        }
        let Some(args) = scope.ssh.args.as_ref().ok().cloned() else {
            return;
        };
        let cancel = Arc::new(AtomicBool::new(false));
        self.terminal_resources.history = Some(HostHistoryRequest {
            scope: scope.clone(),
            cancel: cancel.clone(),
            result: HostHistoryResult::Loading,
        });
        cx.notify();
        let request_cancel = cancel.clone();
        let gate = scope.ssh.adjunct.clone();
        let task = cx.background_executor().spawn(async move {
            let output = gate.run(&request_cancel, || {
                probe_output(&args, READ_HISTORY, FILE_LIMIT + 128, &request_cancel)
            });
            match output {
                Ok(output) => parse_history(&output),
                Err(error) => {
                    tracing::debug!(reason = ?error, "SSH history read did not complete");
                    HostHistoryResult::Notice(failure(error))
                }
            }
        });
        cx.spawn(async move |app, cx| {
            let result = task.await;
            let _ = app.update(cx, |app, cx| {
                if !request_current(
                    &scope,
                    app.host_history_scope(pane_id).as_ref(),
                    &cancel,
                    app.terminal_resources.history.as_ref().map(|r| &r.cancel),
                ) {
                    return;
                }
                if let Some(request) = &mut app.terminal_resources.history {
                    request.result = result;
                    cx.notify();
                }
            });
        })
        .detach();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reads_saved_bash_and_zsh_commands_not_prompts_or_timestamps() {
        assert_eq!(
            parse_history(b"shellumi-history-v1 bash\n#1700000000\ncd src\nls\n"),
            HostHistoryResult::Entries(vec!["ls".into(), "cd src".into()])
        );
        assert_eq!(
            parse_history(
                b"shellumi-history-v1 zsh\n: 1700000000:0;printf '%s' sample\n: 1700000001:1;pwd\n"
            ),
            HostHistoryResult::Entries(vec!["pwd".into(), "printf '%s' sample".into()])
        );
        assert!(matches!(
            parse_history(b"user@host:~$ "),
            HostHistoryResult::Notice(_)
        ));
        assert!(matches!(
            parse_history(b"shellumi-history-v1 unsupported\n"),
            HostHistoryResult::Notice(_)
        ));
    }

    #[cfg(unix)]
    #[test]
    fn fixed_reader_does_not_modify_history_or_source_zsh_configuration() {
        let home = tempfile::tempdir().unwrap();
        let file = home.path().join(".zsh_history");
        let saved = b": 1700000000:0;cd src\n";
        std::fs::write(&file, saved).unwrap();
        std::fs::write(home.path().join(".zshrc"), "exit 42").unwrap();
        let run = || {
            let output = std::process::Command::new("/bin/sh")
                .args(["-c", READ_HISTORY])
                .env_clear()
                .env("PATH", "/usr/bin:/bin")
                .env("HOME", home.path())
                .env("SHELL", "/bin/zsh")
                .output()
                .unwrap();
            assert!(output.status.success());
            parse_history(&output.stdout)
        };
        assert_eq!(run(), HostHistoryResult::Entries(vec!["cd src".into()]));
        assert_eq!(std::fs::read(&file).unwrap(), saved);
        std::fs::remove_file(&file).unwrap();
        std::os::unix::fs::symlink(home.path().join(".zshrc"), &file).unwrap();
        assert!(matches!(run(), HostHistoryResult::Notice(_)));
    }

    #[test]
    fn rejects_partial_records_and_bounds_plain_text() {
        let mut bytes = b"shellumi-history-v1 bash\n".to_vec();
        let mut payload = b"cut command\n".to_vec();
        payload.resize(FILE_LIMIT - 6, b'x');
        payload.extend(b"\nls\x07\n\n!");
        bytes.extend(payload);
        let HostHistoryResult::Entries(entries) = parse_history(&bytes) else {
            panic!("Expected entries")
        };
        assert_eq!(&entries[..2], ["!", "ls"]);
        assert_eq!(entries[2].len(), MAX_ENTRY_CHARS);
        assert_eq!(entries.len(), 3);
    }
}
