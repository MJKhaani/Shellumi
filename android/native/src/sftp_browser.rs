//! Bounded SFTP browser and transfers, authenticated by the same strict SSH host-key policy.
use super::{update, Command, Snapshot};
use serde::Serialize;
use ssh2::{ErrorCode, OpenFlags, OpenType, RenameFlags, Session, Sftp};
use std::{
    io::{Read, Write},
    path::{Component, Path},
    sync::{
        atomic::{AtomicBool, Ordering},
        mpsc::{Receiver, RecvTimeoutError},
        Mutex,
    },
    time::{Duration, Instant},
};
use zeroize::Zeroizing;

const MAX_ENTRIES: usize = 500;
const MAX_PREVIEW: usize = 64 * 1024;
const MAX_OPERATION: Duration = Duration::from_secs(30);
pub(crate) const MAX_TRANSFER: usize = 8 * 1024 * 1024;
const MAX_TRANSFER_TIME: Duration = Duration::from_secs(120);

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
    transfer_done: u64,
    transfer_total: u64,
    download_token: Option<i64>,
    download_name: Option<String>,
    notice: String,
}
impl BrowserFrame {
    pub(crate) fn clear_download(&mut self) {
        self.download_token = None;
        self.download_name = None;
        self.notice.clear();
    }
}
pub(crate) struct Download {
    pub token: i64,
    pub bytes: Zeroizing<Vec<u8>>,
}
pub(crate) enum BrowserAction {
    List(String),
    Preview(String),
    Download(String),
    Upload {
        directory: String,
        name: String,
        nonce: String,
        bytes: Zeroizing<Vec<u8>>,
    },
}

struct Failure {
    message: &'static str,
    fatal: bool,
}
impl Failure {
    fn local(message: &'static str) -> Self {
        Self {
            message,
            fatal: false,
        }
    }
    fn protocol(message: &'static str, error: ssh2::Error) -> Self {
        Self {
            message,
            fatal: !matches!(error.code(), ErrorCode::SFTP(_)),
        }
    }
}

pub(crate) fn valid_path(path: &str) -> bool {
    !path.is_empty()
        && path.len() <= 4096
        && (path == "." || path.starts_with('/'))
        && !path.chars().any(|c| {
            c.is_control() || matches!(c, '\u{202a}'..='\u{202e}' | '\u{2066}'..='\u{2069}')
        })
}

pub(crate) fn valid_name(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= 1024
        && name != "."
        && name != ".."
        && !name.contains('/')
        && !name.chars().any(|c| {
            c.is_control() || matches!(c, '\u{202a}'..='\u{202e}' | '\u{2066}'..='\u{2069}')
        })
}

pub(crate) fn valid_nonce(nonce: &str) -> bool {
    nonce.len() == 32 && nonce.bytes().all(|b| b.is_ascii_hexdigit())
}

fn check(cancel: &AtomicBool, started: Instant) -> Result<(), Failure> {
    if cancel.load(Ordering::Acquire) || started.elapsed() > MAX_OPERATION {
        return Err(Failure {
            message: "SFTP operation canceled or timed out",
            fatal: true,
        });
    }
    Ok(())
}

fn list(sftp: &Sftp, path: &str, cancel: &AtomicBool) -> Result<BrowserFrame, Failure> {
    if !valid_path(path) {
        return Err(Failure::local("Invalid remote path"));
    }
    let started = Instant::now();
    let canonical = sftp
        .realpath(Path::new(path))
        .map_err(|e| Failure::protocol("Cannot resolve remote directory", e))?;
    let canonical_str = canonical
        .to_str()
        .filter(|s| s.starts_with('/') && valid_path(s))
        .ok_or_else(|| Failure::local("Unsupported remote path"))?;
    let mut directory = sftp
        .opendir(&canonical)
        .map_err(|e| Failure::protocol("Cannot open remote directory", e))?;
    let mut frame = BrowserFrame {
        path: canonical_str.to_owned(),
        ..Default::default()
    };
    for _ in 0..MAX_ENTRIES {
        check(cancel, started)?;
        let (name, stat) = match directory.readdir() {
            Ok(entry) => entry,
            // ssh2::Sftp::readdir uses LIBSSH2_ERROR_FILE (-16) for directory EOF.
            Err(e) if e.code() == ErrorCode::Session(-16) => break,
            Err(e) => return Err(Failure::protocol("Cannot read remote directory", e)),
        };
        if name == Path::new(".") || name == Path::new("..") {
            continue;
        }
        let Some(name_str) = name.to_str() else {
            frame.skipped += 1;
            continue;
        };
        if !valid_name(name_str) || !matches!(name.components().next(), Some(Component::Normal(_)))
        {
            frame.skipped += 1;
            continue;
        }
        let joined = canonical.join(&name);
        let Some(path) = joined.to_str().filter(|s| valid_path(s)) else {
            frame.skipped += 1;
            continue;
        };
        frame.entries.push(Entry {
            name: name_str.to_owned(),
            path: path.to_owned(),
            kind: if stat.is_dir() {
                "directory"
            } else if stat.is_file() {
                "file"
            } else {
                "other"
            },
            size: stat.size,
            permissions: stat.perm,
        });
    }
    // A conservative flag: reaching the cap may mean there are further entries.
    frame.truncated = frame.entries.len() + frame.skipped >= MAX_ENTRIES - 2;
    frame
        .entries
        .sort_by(|a, b| (a.kind != "directory", &a.name).cmp(&(b.kind != "directory", &b.name)));
    Ok(frame)
}

fn preview(
    sftp: &Sftp,
    frame: &BrowserFrame,
    path: &str,
    cancel: &AtomicBool,
) -> Result<(String, String), Failure> {
    let entry = frame
        .entries
        .iter()
        .find(|e| e.path == path && e.kind == "file")
        .ok_or_else(|| Failure::local("Select a regular file from the current directory"))?;
    let started = Instant::now();
    let stat = sftp
        .lstat(Path::new(path))
        .map_err(|e| Failure::protocol("Cannot inspect remote file", e))?;
    if !stat.is_file() || stat.size.is_some_and(|s| s > MAX_PREVIEW as u64) {
        return Err(Failure::local(
            "Preview is limited to regular UTF-8 files up to 64 KiB",
        ));
    }
    let mut file = sftp
        .open(Path::new(path))
        .map_err(|e| Failure::protocol("Cannot open remote file", e))?;
    let opened = file
        .stat()
        .map_err(|e| Failure::protocol("Cannot inspect open file", e))?;
    if !opened.is_file() || opened.size.is_some_and(|s| s > MAX_PREVIEW as u64) {
        return Err(Failure::local(
            "Preview is limited to regular UTF-8 files up to 64 KiB",
        ));
    }
    let mut bytes = Zeroizing::new(Vec::new());
    let mut buffer = Zeroizing::new([0u8; 8192]);
    loop {
        check(cancel, started)?;
        let count = file.read(&mut *buffer).map_err(|_| Failure {
            message: "Remote file read failed",
            fatal: true,
        })?;
        if count == 0 {
            break;
        }
        if bytes.len() + count > MAX_PREVIEW {
            return Err(Failure::local("File exceeds the preview limit"));
        }
        bytes.extend_from_slice(&buffer[..count]);
    }
    let text = std::str::from_utf8(&bytes)
        .map_err(|_| Failure::local("Binary or non-UTF-8 file cannot be previewed"))?;
    if text
        .chars()
        .any(|c| c.is_control() && !matches!(c, '\r' | '\n' | '\t'))
    {
        return Err(Failure::local(
            "Binary or control-character content cannot be previewed",
        ));
    }
    Ok((entry.name.clone(), text.to_owned()))
}

fn transfer_check(cancel: &AtomicBool, started: Instant) -> Result<(), Failure> {
    if cancel.load(Ordering::Acquire) || started.elapsed() > MAX_TRANSFER_TIME {
        return Err(Failure {
            message: "Transfer canceled or timed out",
            fatal: true,
        });
    }
    Ok(())
}

fn progress(snapshot: &Mutex<Snapshot>, frame: &mut BrowserFrame, done: usize, total: usize) {
    frame.transfer_done = done as u64;
    frame.transfer_total = total as u64;
    update(snapshot, |s| s.browser = Some(frame.clone()));
}

fn download(
    sftp: &Sftp,
    frame: &mut BrowserFrame,
    path: &str,
    cancel: &AtomicBool,
    snapshot: &Mutex<Snapshot>,
) -> Result<Zeroizing<Vec<u8>>, Failure> {
    if !frame
        .entries
        .iter()
        .any(|e| e.path == path && e.kind == "file")
    {
        return Err(Failure::local(
            "Select a regular file from the current directory",
        ));
    }
    let started = Instant::now();
    let stat = sftp
        .lstat(Path::new(path))
        .map_err(|e| Failure::protocol("Cannot inspect remote file", e))?;
    let size = stat
        .size
        .filter(|s| *s <= MAX_TRANSFER as u64)
        .ok_or_else(|| Failure::local("Download limited to 8 MiB with a known file size"))?
        as usize;
    if !stat.is_file() {
        return Err(Failure::local("Not a regular file"));
    }
    let mut file = sftp
        .open(Path::new(path))
        .map_err(|e| Failure::protocol("Cannot open remote file", e))?;
    let opened = file
        .stat()
        .map_err(|e| Failure::protocol("Cannot inspect open file", e))?;
    if !opened.is_file() || opened.size != stat.size || opened.mtime != stat.mtime {
        return Err(Failure::local("Remote file changed before download"));
    }
    let mut data = Zeroizing::new(Vec::with_capacity(size));
    let mut buffer = Zeroizing::new([0u8; 32768]);
    let mut last = Instant::now();
    progress(snapshot, frame, 0, size);
    loop {
        transfer_check(cancel, started)?;
        let n = file.read(&mut *buffer).map_err(|_| Failure {
            message: "Remote download failed",
            fatal: true,
        })?;
        if n == 0 {
            break;
        }
        if data.len() + n > size {
            return Err(Failure::local("Remote file grew during download"));
        }
        data.extend_from_slice(&buffer[..n]);
        if last.elapsed() >= Duration::from_millis(150) {
            progress(snapshot, frame, data.len(), size);
            last = Instant::now();
        }
    }
    let end = file
        .stat()
        .map_err(|e| Failure::protocol("Cannot recheck remote file", e))?;
    if data.len() != size || end.size != opened.size || end.mtime != opened.mtime {
        return Err(Failure::local("Remote file changed during download"));
    }
    file.close()
        .map_err(|e| Failure::protocol("Cannot close remote file", e))?;
    transfer_check(cancel, started)?;
    progress(snapshot, frame, size, size);
    Ok(data)
}

struct UploadRequest<'a> {
    directory: &'a str,
    name: &'a str,
    nonce: &'a str,
    bytes: &'a [u8],
}

fn upload(
    sftp: &Sftp,
    frame: &mut BrowserFrame,
    request: UploadRequest<'_>,
    cancel: &AtomicBool,
    snapshot: &Mutex<Snapshot>,
) -> Result<(), Failure> {
    let UploadRequest {
        directory,
        name,
        nonce,
        bytes,
    } = request;
    if directory != frame.path
        || !valid_name(name)
        || !valid_nonce(nonce)
        || bytes.len() > MAX_TRANSFER
    {
        return Err(Failure::local(
            "Invalid upload request or directory changed",
        ));
    }
    let started = Instant::now();
    let dest = Path::new(directory).join(name);
    let temp = Path::new(directory).join(format!(".shellumi-upload-{nonce}.part"));
    match sftp.lstat(&dest) {
        Ok(_) => {
            return Err(Failure::local(
                "Destination already exists; choose a different name",
            ))
        }
        Err(e) if e.code() == ErrorCode::SFTP(2) => {}
        Err(e) => return Err(Failure::protocol("Cannot inspect upload destination", e)),
    }
    // Exclusive create: never write into an existing remote file, even if a race occurs.
    let mut file = sftp
        .open_mode(
            &temp,
            OpenFlags::WRITE | OpenFlags::CREATE | OpenFlags::EXCLUSIVE,
            0o600,
            OpenType::File,
        )
        .map_err(|e| Failure::protocol("Cannot create exclusive temporary upload", e))?;
    let result = (|| {
        let mut done = 0;
        let mut last = Instant::now();
        progress(snapshot, frame, 0, bytes.len());
        while done < bytes.len() {
            transfer_check(cancel, started)?;
            let n = file
                .write(&bytes[done..(done + 32768).min(bytes.len())])
                .map_err(|_| Failure {
                    message: "Upload interrupted; temporary .part file may remain",
                    fatal: true,
                })?;
            if n == 0 {
                return Err(Failure {
                    message: "Remote write stalled; temporary .part file may remain",
                    fatal: true,
                });
            }
            done += n;
            if last.elapsed() >= Duration::from_millis(150) {
                progress(snapshot, frame, done, bytes.len());
                last = Instant::now();
            }
        }
        let stat = file
            .stat()
            .map_err(|e| Failure::protocol("Cannot verify uploaded size", e))?;
        if stat.size != Some(bytes.len() as u64) || !stat.is_file() {
            return Err(Failure::local("Uploaded size verification failed"));
        }
        file.close()
            .map_err(|e| Failure::protocol("Cannot close uploaded file", e))?;
        transfer_check(cancel, started)?;
        // Standard SFTP rename without overwrite or native rename extension flags.
        // Requires a server honoring SFTP non-overwrite semantics.
        sftp.rename(&temp, &dest, Some(RenameFlags::empty()))
            .map_err(|e| Failure::protocol("Cannot publish upload without overwrite", e))?;
        progress(snapshot, frame, done, bytes.len());
        Ok(())
    })();
    if let Err(failure) = result {
        drop(file);
        // Avoid deletion after interrupted transport: state is uncertain and a partial
        // uniquely named file is safer than deleting an unverified remote path.
        if !failure.fatal && !cancel.load(Ordering::Acquire) && sftp.unlink(&temp).is_err() {
            return Err(Failure::local(
                "Upload failed; temporary .part file may remain",
            ));
        }
        return Err(failure);
    }
    Ok(())
}

pub(crate) fn run(
    session: &Session,
    snapshot: &Mutex<Snapshot>,
    cancel: &AtomicBool,
    commands: Receiver<Command>,
) -> Result<(), &'static str> {
    let sftp = session
        .sftp()
        .map_err(|_| "Remote SFTP subsystem unavailable")?;
    let mut frame = match list(&sftp, ".", cancel) {
        Ok(frame) => frame,
        Err(e) if !e.fatal => BrowserFrame {
            path: "/".into(),
            error: e.message.into(),
            ..Default::default()
        },
        Err(e) => return Err(e.message),
    };
    if cancel.load(Ordering::Acquire) {
        return Ok(());
    }
    update(snapshot, |s| {
        s.state = "connected";
        s.message = "SFTP connected".into();
        s.browser = Some(frame.clone());
    });
    tracing::info!(event = "android_sftp_connected");
    let mut next_token: i64 = 0;
    while !cancel.load(Ordering::Acquire) {
        match commands.recv_timeout(Duration::from_millis(250)) {
            Ok(Command::Browser(action)) => {
                frame.busy = true;
                frame.error.clear();
                frame.preview_name = None;
                frame.preview_text = None;
                frame.notice.clear();
                frame.transfer_done = 0;
                frame.transfer_total = 0;
                frame.download_token = None;
                frame.download_name = None;
                update(snapshot, |s| {
                    s.download = None;
                    s.browser = Some(frame.clone());
                });
                let result = match action {
                    BrowserAction::List(path) => list(&sftp, &path, cancel).map(|new| {
                        frame = new;
                    }),
                    BrowserAction::Preview(path) => {
                        preview(&sftp, &frame, &path, cancel).map(|(name, text)| {
                            frame.preview_name = Some(name);
                            frame.preview_text = Some(text);
                        })
                    }
                    BrowserAction::Download(path) => {
                        download(&sftp, &mut frame, &path, cancel, snapshot).map(|bytes| {
                            next_token = next_token.saturating_add(1);
                            frame.download_token = Some(next_token);
                            frame.download_name = Path::new(&path)
                                .file_name()
                                .and_then(|n| n.to_str())
                                .map(str::to_owned);
                            frame.notice =
                                "Download verified by size; choose Save to device".into();
                            update(snapshot, |s| {
                                if !cancel.load(Ordering::Acquire) {
                                    s.download = Some(Download {
                                        token: next_token,
                                        bytes,
                                    });
                                }
                            });
                        })
                    }
                    BrowserAction::Upload {
                        directory,
                        name,
                        nonce,
                        bytes,
                    } => upload(
                        &sftp,
                        &mut frame,
                        UploadRequest {
                            directory: &directory,
                            name: &name,
                            nonce: &nonce,
                            bytes: &bytes,
                        },
                        cancel,
                        snapshot,
                    )
                    .map(|()| {
                        frame.notice = "Upload published; refresh to see the file".into();
                    }),
                };
                if cancel.load(Ordering::Acquire) {
                    return Ok(());
                }
                if let Err(e) = result {
                    tracing::warn!(event = "android_sftp_operation_failed", reason = e.message);
                    if e.fatal {
                        return Err(e.message);
                    }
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
        assert!(valid_nonce("0123456789abcdef0123456789abcdef"));
        assert!(!valid_nonce("../escape"));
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
