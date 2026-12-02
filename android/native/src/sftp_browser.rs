//! Read-only SFTP browser, authenticated by the same strict SSH host-key policy.
use super::{update, Command, Snapshot};
use serde::Serialize;
use ssh2::{ErrorCode, Session, Sftp};
use std::{
    io::Read,
    path::{Component, Path},
    sync::{atomic::{AtomicBool, Ordering}, mpsc::{Receiver, RecvTimeoutError}, Mutex},
    time::{Duration, Instant},
};
use zeroize::Zeroizing;

const MAX_ENTRIES: usize = 500;
const MAX_PREVIEW: usize = 64 * 1024;
const MAX_OPERATION: Duration = Duration::from_secs(30);

#[derive(Clone, Serialize)]
struct Entry {
    name: String,
    path: String,
    kind: &'static str,
    size: Option<u64>,
    permissions: Option<u32>,
}
#[derive(Clone, Default, Serialize)]
pub(crate) struct BrowserFrame {
    path: String,
    entries: Vec<Entry>,
    truncated: bool,
    skipped: usize,
    busy: bool,
    error: String,
    preview_name: Option<String>,
    preview_text: Option<String>,
}
pub(crate) enum BrowserAction {
    List(String),
    Preview(String),
}

struct Failure {
    message: &'static str,
    fatal: bool,
}
impl Failure {
    fn local(message: &'static str) -> Self { Self { message, fatal: false } }
    fn protocol(message: &'static str, error: ssh2::Error) -> Self {
        Self { message, fatal: !matches!(error.code(), ErrorCode::SFTP(_)) }
    }
}

pub(crate) fn valid_path(path: &str) -> bool {
    !path.is_empty() && path.len() <= 4096 && (path == "." || path.starts_with('/'))
        && !path.chars().any(|c| c.is_control() || matches!(c, '\u{202a}'..='\u{202e}' | '\u{2066}'..='\u{2069}'))
}

fn valid_name(name: &str) -> bool {
    !name.is_empty() && name.len() <= 1024 && name != "." && name != ".."
        && !name.contains('/') && !name.chars().any(|c| c.is_control() || matches!(c, '\u{202a}'..='\u{202e}' | '\u{2066}'..='\u{2069}'))
}

fn check(cancel: &AtomicBool, started: Instant) -> Result<(), Failure> {
    if cancel.load(Ordering::Acquire) || started.elapsed() > MAX_OPERATION {
        return Err(Failure { message: "SFTP operation canceled or timed out", fatal: true });
    }
    Ok(())
}

fn list(sftp: &Sftp, path: &str, cancel: &AtomicBool) -> Result<BrowserFrame, Failure> {
    if !valid_path(path) { return Err(Failure::local("Invalid remote path")); }
    let started = Instant::now();
    let canonical = sftp.realpath(Path::new(path)).map_err(|e| Failure::protocol("Cannot resolve remote directory", e))?;
    let canonical_str = canonical.to_str().filter(|s| s.starts_with('/') && valid_path(s)).ok_or_else(|| Failure::local("Unsupported remote path"))?;
    let mut directory = sftp.opendir(&canonical).map_err(|e| Failure::protocol("Cannot open remote directory", e))?;
    let mut frame = BrowserFrame { path: canonical_str.to_owned(), ..Default::default() };
    for _ in 0..MAX_ENTRIES {
        check(cancel, started)?;
        let (name, stat) = match directory.readdir() {
            Ok(entry) => entry,
            // ssh2::Sftp::readdir uses LIBSSH2_ERROR_FILE (-16) for directory EOF.
            Err(e) if e.code() == ErrorCode::Session(-16) => break,
            Err(e) => return Err(Failure::protocol("Cannot read remote directory", e)),
        };
        if name == Path::new(".") || name == Path::new("..") { continue; }
        let Some(name_str) = name.to_str() else { frame.skipped += 1; continue; };
        if !valid_name(name_str) || !matches!(name.components().next(), Some(Component::Normal(_))) {
            frame.skipped += 1; continue;
        }
        let joined = canonical.join(&name);
        let Some(path) = joined.to_str().filter(|s| valid_path(s)) else { frame.skipped += 1; continue; };
        frame.entries.push(Entry {
            name: name_str.to_owned(), path: path.to_owned(),
            kind: if stat.is_dir() { "directory" } else if stat.is_file() { "file" } else { "other" },
            size: stat.size,
            permissions: stat.perm,
        });
    }
    // A conservative flag: reaching the cap may mean there are further entries.
    frame.truncated = frame.entries.len() + frame.skipped >= MAX_ENTRIES - 2;
    frame.entries.sort_by(|a, b| (a.kind != "directory", &a.name).cmp(&(b.kind != "directory", &b.name)));
    Ok(frame)
}

fn preview(sftp: &Sftp, frame: &BrowserFrame, path: &str, cancel: &AtomicBool) -> Result<(String, String), Failure> {
    let entry = frame.entries.iter().find(|e| e.path == path && e.kind == "file")
        .ok_or_else(|| Failure::local("Select a regular file from the current directory"))?;
    let started = Instant::now();
    let stat = sftp.lstat(Path::new(path)).map_err(|e| Failure::protocol("Cannot inspect remote file", e))?;
    if !stat.is_file() || stat.size.is_some_and(|s| s > MAX_PREVIEW as u64) {
        return Err(Failure::local("Preview is limited to regular UTF-8 files up to 64 KiB"));
    }
    let mut file = sftp.open(Path::new(path)).map_err(|e| Failure::protocol("Cannot open remote file", e))?;
    let opened = file.stat().map_err(|e| Failure::protocol("Cannot inspect open file", e))?;
    if !opened.is_file() || opened.size.is_some_and(|s| s > MAX_PREVIEW as u64) {
        return Err(Failure::local("Preview is limited to regular UTF-8 files up to 64 KiB"));
    }
    let mut bytes = Zeroizing::new(Vec::new());
    let mut buffer = Zeroizing::new([0u8; 8192]);
    loop {
        check(cancel, started)?;
        let count = file.read(&mut *buffer).map_err(|_| Failure { message: "Remote file read failed", fatal: true })?;
        if count == 0 { break; }
        if bytes.len() + count > MAX_PREVIEW { return Err(Failure::local("File exceeds the preview limit")); }
        bytes.extend_from_slice(&buffer[..count]);
    }
    let text = std::str::from_utf8(&bytes).map_err(|_| Failure::local("Binary or non-UTF-8 file cannot be previewed"))?;
    if text.chars().any(|c| c.is_control() && !matches!(c, '\r' | '\n' | '\t')) {
        return Err(Failure::local("Binary or control-character content cannot be previewed"));
    }
    Ok((entry.name.clone(), text.to_owned()))
}

pub(crate) fn run(session: &Session, snapshot: &Mutex<Snapshot>, cancel: &AtomicBool, commands: Receiver<Command>) -> Result<(), &'static str> {
    let sftp = session.sftp().map_err(|_| "Remote SFTP subsystem unavailable")?;
    let mut frame = match list(&sftp, ".", cancel) {
        Ok(frame) => frame,
        Err(e) if !e.fatal => BrowserFrame { path: "/".into(), error: e.message.into(), ..Default::default() },
        Err(e) => return Err(e.message),
    };
    if cancel.load(Ordering::Acquire) { return Ok(()); }
    update(snapshot, |s| { s.state = "connected"; s.message = "SFTP connected (read-only)".into(); s.browser = Some(frame.clone()); });
    tracing::info!(event = "android_sftp_connected");
    while !cancel.load(Ordering::Acquire) {
        match commands.recv_timeout(Duration::from_millis(250)) {
            Ok(Command::Browser(action)) => {
                frame.busy = true;
                frame.error.clear();
                frame.preview_name = None;
                frame.preview_text = None;
                update(snapshot, |s| s.browser = Some(frame.clone()));
                let result = match action {
                    BrowserAction::List(path) => list(&sftp, &path, cancel).map(|new| { frame = new; }),
                    BrowserAction::Preview(path) => preview(&sftp, &frame, &path, cancel).map(|(name, text)| {
                        frame.preview_name = Some(name);
                        frame.preview_text = Some(text);
                    }),
                };
                if cancel.load(Ordering::Acquire) { return Ok(()); }
                if let Err(e) = result {
                    tracing::warn!(event = "android_sftp_operation_failed", reason = e.message);
                    if e.fatal { return Err(e.message); }
                    frame.error = e.message.into();
                }
                frame.busy = false;
                update(snapshot, |s| s.browser = Some(frame.clone()));
            }
            Ok(_) => return Err("Invalid SFTP session operation"),
            Err(RecvTimeoutError::Disconnected) => return Ok(()),
            Err(RecvTimeoutError::Timeout) => {}
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn rejects_control_and_ambiguous_remote_names() {
        assert!(valid_path("/home/user"));
        assert!(valid_path("."));
        assert!(!valid_path("relative"));
        assert!(!valid_path("/bad\npath"));
        assert!(!valid_path("/bad\u{202e}name"));
        assert!(valid_name("file with spaces.txt"));
        assert!(!valid_name("../file"));
        assert!(!valid_name(".."));
        assert!(!valid_name("bad\0name"));
    }
}
