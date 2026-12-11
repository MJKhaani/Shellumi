//! Authentic RDP clipboard redirection (CLIPRDR) and file transfer backend.
//!
//! Provides bidirectional text clipboard synchronization and streaming file transfers
//! between host machine and remote RDP desktop sessions using Microsoft MS-RDPECLIP specification.

use ironrdp_client::rdp::RdpInputEvent;
use ironrdp_cliprdr::backend::{ClipboardMessage, CliprdrBackend};
use ironrdp_cliprdr::pdu::{
    ClipboardFileAttributes, ClipboardFormat, ClipboardFormatId, ClipboardFormatName,
    ClipboardGeneralCapabilityFlags, FileContentsFlags, FileContentsRequest, FileContentsResponse,
    FileDescriptor, FormatDataRequest, FormatDataResponse, LockDataId, OwnedFormatDataResponse,
};
use ironrdp_core::AsAny;
use shellumi_remote_desktop::{SessionEvent, SessionIdentity, TransferDirection};
use std::collections::{HashSet, VecDeque};
use std::io::{Read, Seek, SeekFrom, Write};
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use tokio::sync::mpsc;

/// Default chunk size for RDP file transfers (64 KiB).
pub const DEFAULT_FILE_CHUNK_SIZE: u32 = 64 * 1024;
/// Hard upper bound for a single FileContentsRequest/Response chunk (1 MiB).
pub const MAX_FILE_CHUNK_SIZE: u32 = 1024 * 1024;
/// Maximum total bytes accepted in a single remote file offer (4 GiB).
pub const MAX_TOTAL_TRANSFER_BYTES: u64 = 4 * 1024 * 1024 * 1024;
/// Maximum text clipboard payload size (16 MiB).
pub const MAX_CLIPBOARD_TEXT_BYTES: usize = 16 * 1024 * 1024;

static STAGING_DIR_SEQ: AtomicU64 = AtomicU64::new(1);
static TRANSFER_ID_SEQ: AtomicU64 = AtomicU64::new(1);

/// Create a private per-session/transfer staging directory with 0700 permissions on Unix.
/// Uses randomized suffix to prevent predictable path collisions; never falls back to a shared directory.
pub fn create_private_staging_dir() -> std::io::Result<PathBuf> {
    let seq = STAGING_DIR_SEQ.fetch_add(1, Ordering::Relaxed);
    let pid = std::process::id();
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    let dir = std::env::temp_dir().join(format!("shellumi-rdp-{pid}-{seq}-{nanos:x}"));
    let mut builder = std::fs::DirBuilder::new();
    builder.recursive(false);
    #[cfg(unix)]
    {
        use std::os::unix::fs::DirBuilderExt;
        builder.mode(0o700);
    }
    builder.create(&dir)?;
    Ok(dir)
}

/// Validate and sanitize an untrusted remote filename.
///
/// Rejects path separators (`/` and `\`), traversal (`..`, `.`), drive/ADS colons (`:`),
/// NUL/control characters, and Windows reserved device names.
pub fn sanitize_remote_filename(raw: &str) -> Result<String, String> {
    if raw.is_empty() {
        return Err("Empty filename".into());
    }
    if raw.chars().any(|c| c == '\0' || (c as u32) < 0x20) {
        return Err("Filename contains control characters".into());
    }
    if raw.contains('/') || raw.contains('\\') {
        return Err("Filename contains path separator".into());
    }
    if raw.contains(':') {
        return Err("Filename contains colon / drive / ADS syntax".into());
    }
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed == "." || trimmed == ".." {
        return Err("Invalid filename".into());
    }
    let stem = trimmed
        .split('.')
        .next()
        .unwrap_or(trimmed)
        .to_ascii_uppercase();
    const RESERVED: &[&str] = &[
        "CON", "PRN", "AUX", "NUL", "COM1", "COM2", "COM3", "COM4", "COM5", "COM6", "COM7", "COM8",
        "COM9", "LPT1", "LPT2", "LPT3", "LPT4", "LPT5", "LPT6", "LPT7", "LPT8", "LPT9",
    ];
    if RESERVED.contains(&stem.as_str()) {
        return Err(format!("Reserved device name: {trimmed}"));
    }
    Ok(trimmed.to_string())
}

/// Expected response kind for an in-flight `FileContentsRequest`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ExpectedResponseKind {
    Size,
    Range { expected_offset: u64, max_len: u32 },
}

/// Staged file descriptor and local path for host-to-remote file transfers.
#[derive(Debug, Clone)]
pub struct StagedFile {
    pub path: PathBuf,
    pub name: String,
    pub size: u64,
    pub descriptor: FileDescriptor,
}

/// Remote file descriptor and download progress for remote-to-host file transfers.
#[derive(Debug)]
pub struct RemoteFile {
    pub index: usize,
    pub name: String,
    pub size: u64,
    pub downloaded_bytes: u64,
    pub local_path: PathBuf,
    pub handle: Option<std::fs::File>,
    pub owned_by_transfer: bool,
}

/// Internal state for Shellumi CLIPRDR backend.
#[derive(Debug)]
pub struct CliprdrInner {
    // Format List Responses carry no identifier. Track every sent list in FIFO order.
    format_acknowledgements: VecDeque<Option<FileOffer>>,
    upload_locks: HashSet<u32>,
    pub local_text: Option<String>,
    pub staged_files: Vec<StagedFile>,
    pub remote_files: Vec<RemoteFile>,
    pub active_transfer_id: Option<u64>,
    pub active_transfer_dir: Option<PathBuf>,
    pub active_download_stream_id: Option<u32>,
    pub expected_response: Option<ExpectedResponseKind>,
    pub active_download_index: usize,
    pub active_lock_id: Option<u32>,
    pub stream_id_counter: u32,
    pub negotiated_capabilities: ClipboardGeneralCapabilityFlags,
    pub is_ready: bool,
    pending_remote_format: Option<ClipboardFormatId>,
    pub allow_send: bool,
    pub allow_receive: bool,
}

#[derive(Clone, Copy, Debug)]
struct FileOffer {
    identity: SessionIdentity,
    paste_after_offer: bool,
    clipboard_sequence: Option<isize>,
}

const MAX_FORMAT_ACKNOWLEDGEMENTS: usize = 64;

impl CliprdrInner {
    fn new() -> Self {
        Self {
            format_acknowledgements: VecDeque::new(),
            upload_locks: HashSet::new(),
            local_text: None,
            staged_files: Vec::new(),
            remote_files: Vec::new(),
            active_transfer_id: None,
            active_transfer_dir: None,
            active_download_stream_id: None,
            expected_response: None,
            active_download_index: 0,
            active_lock_id: None,
            stream_id_counter: 1,
            negotiated_capabilities: ClipboardGeneralCapabilityFlags::empty(),
            is_ready: false,
            pending_remote_format: None,
            allow_send: true,
            allow_receive: true,
        }
    }

    fn next_stream_id(&mut self) -> u32 {
        let id = self.stream_id_counter;
        self.stream_id_counter = self.stream_id_counter.wrapping_add(1).max(1);
        id
    }
}

/// Immutable validated private staging directory for RDP clipboard file transfers.
#[derive(Clone, Debug)]
pub struct PrivateStaging {
    root: PathBuf,
    root_str: String,
}

impl PrivateStaging {
    /// Create a fresh, exclusive, `0700`-protected private staging directory.
    pub fn create() -> std::io::Result<Self> {
        let dir = create_private_staging_dir()?;
        let meta = std::fs::symlink_metadata(&dir)?;
        if meta.file_type().is_symlink() || !meta.is_dir() {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                "Staging root must be a non-symlink directory",
            ));
        }
        let root_str = dir.to_string_lossy().to_string();
        Ok(Self {
            root: dir,
            root_str,
        })
    }

    /// Validate an explicit staging directory path (rejects empty, relative, or symlink roots).
    pub fn from_validated_dir(path: PathBuf) -> std::io::Result<Self> {
        if path.as_os_str().is_empty() || !path.is_absolute() {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                "Staging path must be non-empty and absolute",
            ));
        }
        let mut builder = std::fs::DirBuilder::new();
        builder.recursive(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::DirBuilderExt;
            builder.mode(0o700);
        }
        builder.create(&path)?;
        let meta = std::fs::symlink_metadata(&path)?;
        if meta.file_type().is_symlink() || !meta.is_dir() {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                "Staging root must be a non-symlink directory",
            ));
        }
        let root_str = path.to_string_lossy().to_string();
        Ok(Self {
            root: path,
            root_str,
        })
    }

    pub fn path(&self) -> &std::path::Path {
        &self.root
    }

    pub fn as_str(&self) -> &str {
        &self.root_str
    }

    /// Allocate an exclusively created, `0700`-protected per-transfer subdirectory
    /// inside this validated session root.
    pub fn create_transfer_dir(&self, transfer_id: u64) -> std::io::Result<PathBuf> {
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        let seq = TRANSFER_ID_SEQ.fetch_add(1, Ordering::Relaxed);
        let dir = self
            .root
            .join(format!("xfer-{transfer_id}-{seq}-{nanos:x}"));
        let mut builder = std::fs::DirBuilder::new();
        builder.recursive(false);
        #[cfg(unix)]
        {
            use std::os::unix::fs::DirBuilderExt;
            builder.mode(0o700);
        }
        builder.create(&dir)?;
        Ok(dir)
    }
}

/// Thread-safe cross-platform CLIPRDR backend for Shellumi.
#[derive(Clone, Debug)]
pub struct ShellumiCliprdrBackend {
    pub inner: Arc<Mutex<CliprdrInner>>,
    pub proxy: Arc<Mutex<Option<mpsc::UnboundedSender<RdpInputEvent>>>>,
    pub worker_tx: async_channel::Sender<SessionEvent>,
    pub staging: Option<PrivateStaging>,
    pub temp_dir: String,
    file_clipboard_epoch: Option<u64>,
}

impl AsAny for ShellumiCliprdrBackend {
    fn as_any(&self) -> &dyn core::any::Any {
        self
    }

    fn as_any_mut(&mut self) -> &mut dyn core::any::Any {
        self
    }
}

impl ShellumiCliprdrBackend {
    /// Create a new clipboard backend instance from a validated `PrivateStaging` (or `None` to disable file receive).
    pub fn new_with_staging(
        proxy: Arc<Mutex<Option<mpsc::UnboundedSender<RdpInputEvent>>>>,
        worker_tx: async_channel::Sender<SessionEvent>,
        staging: Option<PrivateStaging>,
    ) -> Self {
        let temp_dir = staging
            .as_ref()
            .map(|s| s.as_str().to_string())
            .unwrap_or_default();
        let mut inner = CliprdrInner::new();
        if staging.is_none() {
            inner.allow_receive = true; // text receive remains independent; file receive checks staging.is_some()
        }
        Self {
            inner: Arc::new(Mutex::new(inner)),
            proxy,
            worker_tx,
            staging,
            temp_dir,
            file_clipboard_epoch: None,
        }
    }

    pub(crate) fn with_file_clipboard_epoch(mut self, epoch: u64) -> Self {
        self.file_clipboard_epoch = Some(epoch);
        self
    }

    /// Create a new clipboard backend instance (fail-closed if `temp_dir` is empty/invalid).
    pub fn new(
        proxy: Arc<Mutex<Option<mpsc::UnboundedSender<RdpInputEvent>>>>,
        worker_tx: async_channel::Sender<SessionEvent>,
        temp_dir: impl Into<String>,
    ) -> Self {
        let raw = temp_dir.into();
        let staging = PrivateStaging::from_validated_dir(PathBuf::from(raw)).ok();
        Self::new_with_staging(proxy, worker_tx, staging)
    }

    /// Returns true if immutable private staging is initialized for file receive.
    pub fn has_private_staging(&self) -> bool {
        self.staging.is_some()
    }

    /// Update clipboard direction permissions at runtime (e.g. view-only or user policy).
    pub fn set_policy(&self, allow_send: bool, allow_receive: bool) {
        let cancelled_transfer_id = {
            let mut inner = self.inner.lock().unwrap();
            inner.allow_send = allow_send;
            inner.allow_receive = allow_receive;
            if !allow_send {
                inner.local_text = None;
                inner.staged_files.clear();
                inner.upload_locks.clear();
                // Keep the queue positions to correlate subsequent acknowledgements.
                for entry in &mut inner.format_acknowledgements {
                    *entry = None;
                }
            }
            if !allow_receive {
                inner.pending_remote_format = None;
                Self::abort_download_locked(&mut inner)
            } else {
                None
            }
        };
        if let Some(transfer_id) = cancelled_transfer_id {
            let _ = self.worker_tx.try_send(SessionEvent::TransferCancelled {
                transfer_id,
                direction: TransferDirection::Download,
            });
        }
    }

    /// Cancel an active transfer by ID (returns true if matched and cancelled).
    pub fn cancel_transfer(&self, transfer_id: u64) -> bool {
        let cancelled = {
            let mut inner = self.inner.lock().unwrap();
            if inner.active_transfer_id == Some(transfer_id) {
                Self::abort_download_locked(&mut inner)
            } else {
                None
            }
        };
        if let Some(id) = cancelled {
            let _ = self.worker_tx.try_send(SessionEvent::TransferCancelled {
                transfer_id: id,
                direction: TransferDirection::Download,
            });
            return true;
        }
        false
    }

    fn abort_download_locked(inner: &mut CliprdrInner) -> Option<u64> {
        let transfer_id = inner.active_transfer_id.take()?;
        inner.active_download_stream_id = None;
        inner.expected_response = None;
        for f in &mut inner.remote_files {
            f.handle.take();
            if f.owned_by_transfer {
                if let Err(error) = std::fs::remove_file(&f.local_path) {
                    tracing::warn!(%error, "Failed to remove owned download file");
                }
            }
        }
        inner.remote_files.clear();
        if let Some(dir) = inner.active_transfer_dir.take() {
            if let Err(error) = std::fs::remove_dir(&dir) {
                tracing::warn!(%error, "Failed to remove download directory");
            }
        }
        Some(transfer_id)
    }

    /// Dispatch a clipboard message back to IronRDP runner.
    pub fn send_message(&self, message: ClipboardMessage) {
        if let Some(sender) = self.proxy.lock().unwrap().as_ref() {
            if sender.send(RdpInputEvent::Clipboard(message)).is_err() {
                tracing::debug!("RDP clipboard transport closed before sending message");
            }
        }
    }

    /// Stage text to copy from host to remote machine (enforces `allow_send` policy).
    pub fn set_local_text(&self, text: String) {
        if text.len() > MAX_CLIPBOARD_TEXT_BYTES {
            tracing::warn!("Rejected oversized local RDP clipboard text");
            return;
        }
        let mut inner = self.inner.lock().unwrap();
        if !inner.allow_send || inner.format_acknowledgements.iter().any(Option::is_some) {
            return;
        }
        inner.staged_files.clear();
        inner.upload_locks.clear();
        inner.local_text = Some(text);
        if inner.is_ready {
            self.send_text_format_list(&mut inner);
        }
    }

    fn send_format_list(
        &self,
        inner: &mut CliprdrInner,
        message: ClipboardMessage,
        offer: Option<FileOffer>,
    ) {
        if inner.format_acknowledgements.len() == MAX_FORMAT_ACKNOWLEDGEMENTS {
            tracing::warn!("RDP clipboard format acknowledgements exceeded queue limit");
            return;
        }
        inner.format_acknowledgements.push_back(offer);
        self.send_message(message);
    }

    fn send_text_format_list(&self, inner: &mut CliprdrInner) {
        self.send_format_list(
            inner,
            ClipboardMessage::SendInitiateCopy(vec![ClipboardFormat::new(
                ClipboardFormatId::CF_UNICODETEXT,
            )]),
            None,
        );
    }

    /// Retrieve currently staged local text.
    pub fn get_local_text(&self) -> Option<String> {
        self.inner.lock().unwrap().local_text.clone()
    }

    /// Stage files on the host into an immutable private snapshot directory for transfer.
    pub fn stage_files(&self, paths: &[PathBuf]) -> Result<Vec<FileDescriptor>, String> {
        self.stage_file_offer(paths, None)
    }

    pub(crate) fn offer_files(
        &self,
        paths: &[PathBuf],
        identity: SessionIdentity,
        paste_after_offer: bool,
        clipboard_sequence: Option<isize>,
    ) -> Result<(), String> {
        self.stage_file_offer(
            paths,
            Some(FileOffer {
                identity,
                paste_after_offer,
                clipboard_sequence,
            }),
        )
        .map(|_| ())
    }

    fn stage_file_offer(
        &self,
        paths: &[PathBuf],
        offer: Option<FileOffer>,
    ) -> Result<Vec<FileDescriptor>, String> {
        {
            let inner = self.inner.lock().unwrap();
            if !inner.allow_send {
                return Err("Clipboard send is disabled by policy".into());
            }
            if offer.is_some() {
                if !inner.is_ready {
                    return Err("RDP clipboard is still starting. Try again in a moment.".into());
                }
                if !inner
                    .negotiated_capabilities
                    .contains(ClipboardGeneralCapabilityFlags::STREAM_FILECLIP_ENABLED)
                {
                    return Err(
                        "The remote desktop did not enable clipboard file transfers.".into(),
                    );
                }
                // This IronRDP version encodes these names as UTF-16. The
                // 32-byte short-name fields cannot represent FileGroupDescriptorW
                // or Preferred DropEffect; a successful ACK would not make
                // those truncated names usable by Explorer.
                if !inner
                    .negotiated_capabilities
                    .contains(ClipboardGeneralCapabilityFlags::USE_LONG_FORMAT_NAMES)
                {
                    return Err("The remote desktop did not negotiate long clipboard format names for files. Use an explicitly shared folder instead.".into());
                }
                if inner.format_acknowledgements.iter().any(Option::is_some)
                    || inner.format_acknowledgements.len() >= MAX_FORMAT_ACKNOWLEDGEMENTS
                {
                    return Err(
                        "The remote desktop has not acknowledged the previous clipboard offer."
                            .into(),
                    );
                }
            }
        }
        let staging = self
            .staging
            .as_ref()
            .ok_or_else(|| "Private staging unavailable for file snapshot".to_string())?;

        let offer_id = TRANSFER_ID_SEQ.fetch_add(1, Ordering::Relaxed);
        let offer_dir = staging
            .create_transfer_dir(offer_id)
            .map_err(|e| format!("Failed to create private upload snapshot directory: {e}"))?;

        let mut descriptors = Vec::new();
        let mut staged = Vec::new();
        let mut seen_names: HashSet<String> = HashSet::new();
        let mut total_bytes: u64 = 0;

        for path in paths {
            let sym_meta = std::fs::symlink_metadata(path)
                .map_err(|e| format!("Failed to inspect {}: {e}", path.display()))?;
            if sym_meta.file_type().is_symlink() || !sym_meta.file_type().is_file() {
                let _ = std::fs::remove_dir_all(&offer_dir);
                return Err(format!(
                    "Selected path is not an authorized regular file: {}",
                    path.display()
                ));
            }
            let raw_name = path.file_name().and_then(|n| n.to_str()).unwrap_or("");
            let file_name = sanitize_remote_filename(raw_name).inspect_err(|_| {
                if let Err(error) = std::fs::remove_dir_all(&offer_dir) {
                    tracing::warn!(kind = ?error.kind(), "Could not clean up rejected clipboard staging");
                }
            })?;
            if file_name.encode_utf16().count() > 259 {
                let _ = std::fs::remove_dir_all(&offer_dir);
                return Err("A selected filename is too long for the RDP clipboard.".into());
            }
            if !seen_names.insert(file_name.to_ascii_lowercase()) {
                let _ = std::fs::remove_dir_all(&offer_dir);
                return Err(format!("Duplicate or case-colliding filename: {file_name}"));
            }

            let mut src = std::fs::File::open(path)
                .map_err(|e| format!("Failed to open {}: {e}", path.display()))?;
            let snapshot_path = offer_dir.join(&file_name);
            let mut opts = std::fs::OpenOptions::new();
            opts.write(true).create_new(true);
            #[cfg(unix)]
            {
                use std::os::unix::fs::OpenOptionsExt;
                opts.mode(0o600);
            }
            let mut dst = opts
                .open(&snapshot_path)
                .map_err(|e| format!("Failed to create immutable snapshot: {e}"))?;
            let copied = std::io::copy(&mut src, &mut dst)
                .map_err(|e| format!("Failed to copy immutable snapshot: {e}"))?;
            dst.flush()
                .map_err(|e| format!("Failed to flush immutable snapshot: {e}"))?;

            total_bytes = total_bytes.saturating_add(copied);
            if total_bytes > MAX_TOTAL_TRANSFER_BYTES {
                let _ = std::fs::remove_dir_all(&offer_dir);
                return Err("Selected files exceed upload transfer quota".into());
            }

            let desc = FileDescriptor::new(file_name.clone())
                .with_file_size(copied)
                .with_attributes(ClipboardFileAttributes::NORMAL);

            descriptors.push(desc.clone());
            staged.push(StagedFile {
                path: snapshot_path,
                name: file_name,
                size: copied,
                descriptor: desc,
            });
        }

        if descriptors.is_empty() {
            let _ = std::fs::remove_dir_all(&offer_dir);
            return Err("No valid files to stage".into());
        }

        {
            let mut inner = self.inner.lock().unwrap();
            if !inner.allow_send {
                let _ = std::fs::remove_dir_all(&offer_dir);
                return Err("Clipboard send revoked during staging".into());
            }
            inner.local_text = None;
            inner.upload_locks.clear();
            inner.staged_files = staged;
            if inner.is_ready {
                self.send_format_list(
                    &mut inner,
                    ClipboardMessage::SendInitiateFileCopy(descriptors.clone()),
                    offer,
                );
            }
        }
        Ok(descriptors)
    }

    /// Advance downloading of remote files or emit completion event when all files are downloaded.
    fn advance_download_or_finish(&self, transfer_id: u64) {
        let mut inner = self.inner.lock().unwrap();
        if inner.active_transfer_id != Some(transfer_id) {
            tracing::debug!(
                transfer_id,
                "Ignoring download advancement for a retired transfer"
            );
            return;
        }
        let idx = inner.active_download_index;
        if let Some(f) = inner.remote_files.get_mut(idx) {
            if let Some(mut handle) = f.handle.take() {
                if let Err(error) = handle.flush() {
                    tracing::error!(transfer_id, %error, "Could not flush downloaded file");
                    drop(handle);
                    drop(inner);
                    self.fail_active_download(
                        transfer_id,
                        format!("Failed to flush staging file: {error}"),
                    );
                    return;
                }
            }
        }
        inner.active_download_index += 1;

        if inner.active_download_index < inner.remote_files.len() {
            let next_idx = inner.active_download_index;
            let stream_id = inner.next_stream_id();
            inner.active_download_stream_id = Some(stream_id);
            inner.expected_response = Some(ExpectedResponseKind::Size);
            let req = FileContentsRequest {
                stream_id,
                index: next_idx as i32,
                flags: FileContentsFlags::SIZE,
                position: 0,
                requested_size: 8,
                data_id: inner.active_lock_id,
            };
            drop(inner);
            self.send_message(ClipboardMessage::SendFileContentsRequest(req));
        } else {
            let file_names: Vec<String> =
                inner.remote_files.iter().map(|f| f.name.clone()).collect();
            inner.active_transfer_id = None;
            let target_dir = inner
                .active_transfer_dir
                .take()
                .map(|p| p.to_string_lossy().to_string())
                .unwrap_or_else(|| self.temp_dir.clone());
            inner.active_download_stream_id = None;
            inner.expected_response = None;
            drop(inner);

            let _ = self.worker_tx.try_send(SessionEvent::TransferCompleted {
                transfer_id,
                direction: TransferDirection::Download,
                files: file_names.clone(),
                target_dir: Some(target_dir.clone()),
            });
            let _ = self.worker_tx.try_send(SessionEvent::ServerFilesReceived {
                files: file_names,
                target_dir,
            });
        }
    }

    fn fail_active_download(&self, expected_id: u64, reason: String) {
        let mut inner = self.inner.lock().unwrap();
        if inner.active_transfer_id != Some(expected_id) {
            tracing::debug!(
                expected_id,
                "Ignoring download failure for a retired transfer"
            );
            return;
        }
        let Some(transfer_id) = Self::abort_download_locked(&mut inner) else {
            tracing::warn!("Ignoring download failure without an active transfer");
            return;
        };
        drop(inner);

        let _ = self.worker_tx.try_send(SessionEvent::TransferFailed {
            transfer_id,
            direction: TransferDirection::Download,
            reason,
        });
    }
}

impl CliprdrBackend for ShellumiCliprdrBackend {
    fn temporary_directory(&self) -> &str {
        &self.temp_dir
    }

    fn client_capabilities(&self) -> ClipboardGeneralCapabilityFlags {
        let mut flags = ClipboardGeneralCapabilityFlags::USE_LONG_FORMAT_NAMES;
        if self.staging.is_some() {
            flags |= ClipboardGeneralCapabilityFlags::STREAM_FILECLIP_ENABLED
                | ClipboardGeneralCapabilityFlags::FILECLIP_NO_FILE_PATHS
                | ClipboardGeneralCapabilityFlags::CAN_LOCK_CLIPDATA
                | ClipboardGeneralCapabilityFlags::HUGE_FILE_SUPPORT_ENABLED;
        }
        flags
    }

    fn on_ready(&mut self) {
        let mut inner = self.inner.lock().unwrap();
        inner.is_ready = true;
        if inner.allow_send {
            if !inner.staged_files.is_empty() {
                let descriptors = inner
                    .staged_files
                    .iter()
                    .map(|f| f.descriptor.clone())
                    .collect();
                self.send_format_list(
                    &mut inner,
                    ClipboardMessage::SendInitiateFileCopy(descriptors),
                    None,
                );
            } else if inner.local_text.is_some() {
                self.send_text_format_list(&mut inner);
            }
        }
        if let Some(format) = inner
            .pending_remote_format
            .take()
            .filter(|_| inner.allow_receive)
        {
            self.send_message(ClipboardMessage::SendInitiatePaste(format));
        }
        if let Some(transport_epoch) = self.file_clipboard_epoch.filter(|_| {
            self.staging.is_some()
                && inner.negotiated_capabilities.contains(
                    ClipboardGeneralCapabilityFlags::STREAM_FILECLIP_ENABLED
                        | ClipboardGeneralCapabilityFlags::USE_LONG_FORMAT_NAMES,
                )
        }) {
            if self
                .worker_tx
                .try_send(SessionEvent::FileClipboardReady { transport_epoch })
                .is_err()
            {
                tracing::warn!("Could not publish file clipboard readiness");
            }
        }
        tracing::debug!("CLIPRDR channel is ready for clipboard operations");
    }

    fn on_request_format_list(&mut self) {
        // Monitor Ready requires an initial Format List even if the user
        // hasn't shared anything. IronRDP bundles the client capabilities
        // with this response and waits for its acknowledgement before Ready.
        // Never read the native clipboard to initialize the channel.
        let mut inner = self.inner.lock().unwrap();
        self.send_format_list(
            &mut inner,
            ClipboardMessage::SendInitiateCopy(Vec::new()),
            None,
        );
    }

    fn on_format_list_response(&mut self, ok: bool) {
        tracing::debug!(ok, "CLIPRDR format list response received");
        let mut inner = self.inner.lock().unwrap();
        let offer = inner.format_acknowledgements.pop_front().flatten();
        if let Some(offer) = offer.filter(|_| inner.allow_send) {
            if !ok {
                inner.staged_files.clear();
                inner.upload_locks.clear();
            }
            if self
                .worker_tx
                .try_send(SessionEvent::ClipboardFileOffer {
                    identity: offer.identity,
                    paste_after_offer: offer.paste_after_offer,
                    clipboard_sequence: offer.clipboard_sequence,
                    result: if ok {
                        Ok(())
                    } else {
                        Err("The remote desktop rejected the clipboard file offer.".into())
                    },
                })
                .is_err()
            {
                tracing::warn!("Could not publish RDP clipboard file offer acknowledgement");
            }
        }
    }

    fn on_process_negotiated_capabilities(
        &mut self,
        capabilities: ClipboardGeneralCapabilityFlags,
    ) {
        let mut inner = self.inner.lock().unwrap();
        inner.negotiated_capabilities = capabilities;
        tracing::debug!(
            ?capabilities,
            "CLIPRDR capabilities negotiated with remote RDP server"
        );
    }

    fn on_remote_copy(&mut self, available_formats: &[ClipboardFormat]) {
        let mut inner = self.inner.lock().unwrap();
        if !inner.allow_receive {
            return;
        }
        let file_format = self.staging.as_ref().and_then(|_| {
            available_formats.iter().find(|format| {
                format
                    .name
                    .as_ref()
                    .is_some_and(|name| name.value() == ClipboardFormatName::FILE_LIST.value())
            })
        });
        let selected = file_format
            .or_else(|| {
                available_formats
                    .iter()
                    .find(|format| format.id == ClipboardFormatId::CF_UNICODETEXT)
            })
            .map(|format| format.id);
        if inner.is_ready {
            if let Some(format) = selected {
                self.send_message(ClipboardMessage::SendInitiatePaste(format));
            }
        } else {
            // Some servers advertise their clipboard before acknowledging
            // the client's first list. IronRDP rejects paste until Ready.
            inner.pending_remote_format = selected;
        }
    }

    fn on_format_data_request(&mut self, request: FormatDataRequest) {
        if request.format == ClipboardFormatId::CF_UNICODETEXT {
            let inner = self.inner.lock().unwrap();
            if inner.allow_send {
                if let Some(text) = inner.local_text.as_ref() {
                    self.send_message(ClipboardMessage::SendFormatData(
                        OwnedFormatDataResponse::new_unicode_string(text),
                    ));
                    return;
                }
            }
        } else if request.format == ClipboardFormatId::CF_TEXT {
            let inner = self.inner.lock().unwrap();
            if inner.allow_send {
                if let Some(text) = inner.local_text.as_ref() {
                    self.send_message(ClipboardMessage::SendFormatData(
                        OwnedFormatDataResponse::new_string(text),
                    ));
                    return;
                }
            }
        }

        self.send_message(ClipboardMessage::SendFormatData(
            OwnedFormatDataResponse::new_error(),
        ));
    }

    fn on_format_data_response(&mut self, response: FormatDataResponse<'_>) {
        if response.is_error() {
            tracing::warn!("Remote format data response indicated an error");
            return;
        }
        if !self.inner.lock().unwrap().allow_receive {
            return;
        }

        if response.data().len() > MAX_CLIPBOARD_TEXT_BYTES.saturating_mul(2).saturating_add(2) {
            tracing::warn!("Rejected oversized remote RDP clipboard payload");
            return;
        }
        if let Ok(text) = response.to_unicode_string() {
            let cleaned = text.trim_matches('\0').to_string();
            if cleaned.len() <= MAX_CLIPBOARD_TEXT_BYTES {
                tracing::debug!(
                    len = cleaned.len(),
                    "Received unicode text clipboard from remote"
                );
                let _ = self
                    .worker_tx
                    .try_send(SessionEvent::ServerClipboard(cleaned));
            } else {
                tracing::warn!(
                    len = cleaned.len(),
                    "Rejected oversized remote clipboard text"
                );
            }
        }
    }

    fn on_file_contents_request(&mut self, request: FileContentsRequest) {
        let (file_path, file_size) = {
            let inner = self.inner.lock().unwrap();
            if !inner.allow_send
                || request
                    .data_id
                    .is_some_and(|id| !inner.upload_locks.contains(&id))
            {
                drop(inner);
                self.send_message(ClipboardMessage::SendFileContentsResponse(
                    FileContentsResponse::new_error(request.stream_id),
                ));
                return;
            }
            if request.index < 0 || (request.index as usize) >= inner.staged_files.len() {
                tracing::error!(
                    index = request.index,
                    "Invalid file index in FileContentsRequest"
                );
                drop(inner);
                self.send_message(ClipboardMessage::SendFileContentsResponse(
                    FileContentsResponse::new_error(request.stream_id),
                ));
                return;
            }
            let staged = &inner.staged_files[request.index as usize];
            (staged.path.clone(), staged.size)
        };

        if request.flags.contains(FileContentsFlags::SIZE) {
            self.send_message(ClipboardMessage::SendFileContentsResponse(
                FileContentsResponse::new_size_response(request.stream_id, file_size),
            ));
            return;
        }

        if request.flags.contains(FileContentsFlags::RANGE) {
            if request.position > file_size {
                self.send_message(ClipboardMessage::SendFileContentsResponse(
                    FileContentsResponse::new_error(request.stream_id),
                ));
                return;
            }
            let remaining = file_size.saturating_sub(request.position);
            let capped_len = (u64::from(request.requested_size))
                .min(u64::from(MAX_FILE_CHUNK_SIZE))
                .min(remaining) as usize;
            let mut file = match std::fs::File::open(&file_path) {
                Ok(f) => f,
                Err(e) => {
                    tracing::error!("Failed to open staged file {}: {e}", file_path.display());
                    self.send_message(ClipboardMessage::SendFileContentsResponse(
                        FileContentsResponse::new_error(request.stream_id),
                    ));
                    return;
                }
            };

            if let Err(e) = file.seek(SeekFrom::Start(request.position)) {
                tracing::error!("Failed to seek in staged file: {e}");
                self.send_message(ClipboardMessage::SendFileContentsResponse(
                    FileContentsResponse::new_error(request.stream_id),
                ));
                return;
            }

            let mut buffer = vec![0u8; capped_len];
            match file.read(&mut buffer) {
                Ok(read_bytes) => {
                    let inner = self.inner.lock().unwrap();
                    if !inner.allow_send
                        || request
                            .data_id
                            .is_some_and(|id| !inner.upload_locks.contains(&id))
                        || !inner
                            .staged_files
                            .get(request.index as usize)
                            .is_some_and(|entry| entry.path == file_path)
                    {
                        self.send_message(ClipboardMessage::SendFileContentsResponse(
                            FileContentsResponse::new_error(request.stream_id),
                        ));
                        return;
                    }
                    buffer.truncate(read_bytes);
                    self.send_message(ClipboardMessage::SendFileContentsResponse(
                        FileContentsResponse::new_data_response(request.stream_id, buffer),
                    ));
                }
                Err(e) => {
                    tracing::error!("Failed to read staged file: {e}");
                    self.send_message(ClipboardMessage::SendFileContentsResponse(
                        FileContentsResponse::new_error(request.stream_id),
                    ));
                }
            }
            return;
        }

        self.send_message(ClipboardMessage::SendFileContentsResponse(
            FileContentsResponse::new_error(request.stream_id),
        ));
    }

    fn on_file_contents_response(&mut self, response: FileContentsResponse<'_>) {
        let stream_id = response.stream_id();
        let mut inner = self.inner.lock().unwrap();

        if !inner.allow_receive || self.staging.is_none() {
            if let Some(tid) = Self::abort_download_locked(&mut inner) {
                drop(inner);
                let _ = self.worker_tx.try_send(SessionEvent::TransferCancelled {
                    transfer_id: tid,
                    direction: TransferDirection::Download,
                });
            }
            return;
        }

        if inner.active_download_stream_id != Some(stream_id) {
            return;
        }

        let Some(transfer_id) = inner.active_transfer_id else {
            return;
        };
        if response.is_error() {
            tracing::warn!(stream_id, "FileContentsResponse error received");
            drop(inner);
            self.fail_active_download(
                transfer_id,
                "Remote host returned file contents error".into(),
            );
            return;
        }

        let current_idx = inner.active_download_index;
        if current_idx >= inner.remote_files.len() {
            return;
        }

        let expected = match inner.expected_response {
            Some(e) => e,
            None => {
                drop(inner);
                self.fail_active_download(transfer_id, "Unsolicited FileContentsResponse".into());
                return;
            }
        };

        let data = response.data();

        match expected {
            ExpectedResponseKind::Size => {
                let Ok(size) = response.data_as_size() else {
                    drop(inner);
                    self.fail_active_download(transfer_id, "Malformed SIZE response".into());
                    return;
                };
                // Earlier files have completed, so their sizes come from SIZE
                // responses. The remaining descriptors are only estimates.
                let actual_total = inner.remote_files[..current_idx]
                    .iter()
                    .try_fold(size, |total, file| total.checked_add(file.size));
                if !matches!(actual_total, Some(total) if total <= MAX_TOTAL_TRANSFER_BYTES) {
                    tracing::warn!(
                        transfer_id,
                        "Actual download size exceeds the transfer budget"
                    );
                    drop(inner);
                    self.fail_active_download(
                        transfer_id,
                        "Actual download size exceeds the transfer budget".into(),
                    );
                    return;
                }
                inner.remote_files[current_idx].size = size;
                let local_path = inner.remote_files[current_idx].local_path.clone();

                let mut opts = std::fs::OpenOptions::new();
                opts.write(true).create_new(true);
                #[cfg(unix)]
                {
                    use std::os::unix::fs::OpenOptionsExt;
                    opts.mode(0o600);
                }
                let mut file = match opts.open(&local_path) {
                    Ok(f) => {
                        inner.remote_files[current_idx].owned_by_transfer = true;
                        f
                    }
                    Err(e) => {
                        drop(inner);
                        self.fail_active_download(
                            transfer_id,
                            format!("Failed to create staging file: {e}"),
                        );
                        return;
                    }
                };

                if size == 0 {
                    if let Err(e) = file.flush() {
                        drop(inner);
                        self.fail_active_download(
                            transfer_id,
                            format!("Failed to flush zero-byte file: {e}"),
                        );
                        return;
                    }
                    drop(file);
                    drop(inner);
                    self.advance_download_or_finish(transfer_id);
                    return;
                }

                inner.remote_files[current_idx].handle = Some(file);
                let chunk_size = std::cmp::min(size, DEFAULT_FILE_CHUNK_SIZE as u64) as u32;
                inner.expected_response = Some(ExpectedResponseKind::Range {
                    expected_offset: 0,
                    max_len: chunk_size,
                });
                let req = FileContentsRequest {
                    stream_id,
                    index: current_idx as i32,
                    flags: FileContentsFlags::RANGE,
                    position: 0,
                    requested_size: chunk_size,
                    data_id: inner.active_lock_id,
                };
                drop(inner);
                self.send_message(ClipboardMessage::SendFileContentsRequest(req));
            }
            ExpectedResponseKind::Range {
                expected_offset,
                max_len,
            } => {
                if data.is_empty() {
                    drop(inner);
                    self.fail_active_download(
                        transfer_id,
                        "Unexpected empty RANGE response before EOF".into(),
                    );
                    return;
                }
                if data.len() > max_len as usize {
                    drop(inner);
                    self.fail_active_download(transfer_id, "Oversized RANGE response".into());
                    return;
                }
                let total_size = inner.remote_files[current_idx].size;
                let Some(next_downloaded) = expected_offset.checked_add(data.len() as u64) else {
                    drop(inner);
                    self.fail_active_download(
                        transfer_id,
                        "Offset overflow in file transfer".into(),
                    );
                    return;
                };
                if next_downloaded > total_size {
                    drop(inner);
                    self.fail_active_download(
                        transfer_id,
                        "Remote sent more bytes than advertised size".into(),
                    );
                    return;
                }

                let Some(handle) = inner.remote_files[current_idx].handle.as_mut() else {
                    drop(inner);
                    self.fail_active_download(
                        transfer_id,
                        "Missing open staging file handle".into(),
                    );
                    return;
                };
                if let Err(e) = handle.write_all(data) {
                    drop(inner);
                    self.fail_active_download(
                        transfer_id,
                        format!("Failed to write staging file: {e}"),
                    );
                    return;
                }

                inner.remote_files[current_idx].downloaded_bytes = next_downloaded;
                let file_name = inner.remote_files[current_idx].name.clone();
                let _ = self.worker_tx.try_send(SessionEvent::TransferProgress {
                    transfer_id,
                    file_index: current_idx,
                    file_name,
                    bytes_transferred: next_downloaded,
                    file_total_bytes: total_size,
                });

                if next_downloaded >= total_size {
                    drop(inner);
                    self.advance_download_or_finish(transfer_id);
                } else {
                    let remaining = total_size - next_downloaded;
                    let next_chunk =
                        std::cmp::min(remaining, DEFAULT_FILE_CHUNK_SIZE as u64) as u32;
                    inner.expected_response = Some(ExpectedResponseKind::Range {
                        expected_offset: next_downloaded,
                        max_len: next_chunk,
                    });
                    let req = FileContentsRequest {
                        stream_id,
                        index: current_idx as i32,
                        flags: FileContentsFlags::RANGE,
                        position: next_downloaded,
                        requested_size: next_chunk,
                        data_id: inner.active_lock_id,
                    };
                    drop(inner);
                    self.send_message(ClipboardMessage::SendFileContentsRequest(req));
                }
            }
        }
    }

    fn on_lock(&mut self, data_id: LockDataId) {
        let mut inner = self.inner.lock().unwrap();
        if inner.allow_send && !inner.staged_files.is_empty() && inner.upload_locks.len() < 64 {
            inner.upload_locks.insert(data_id.0);
        }
    }

    fn on_unlock(&mut self, data_id: LockDataId) {
        self.inner.lock().unwrap().upload_locks.remove(&data_id.0);
    }

    fn on_remote_file_list(&mut self, files: &[FileDescriptor], clip_data_id: Option<u32>) {
        if files.is_empty() {
            return;
        }
        if !self.inner.lock().unwrap().allow_receive {
            return;
        }
        let Some(staging) = self.staging.as_ref() else {
            let transfer_id = TRANSFER_ID_SEQ.fetch_add(1, Ordering::Relaxed);
            let _ = self.worker_tx.try_send(SessionEvent::TransferFailed {
                transfer_id,
                direction: TransferDirection::Download,
                reason: "File receive disabled: private staging directory unavailable".into(),
            });
            return;
        };

        let transfer_id = TRANSFER_ID_SEQ.fetch_add(1, Ordering::Relaxed);
        let transfer_dir = match staging.create_transfer_dir(transfer_id) {
            Ok(d) => d,
            Err(err) => {
                let _ = self.worker_tx.try_send(SessionEvent::TransferFailed {
                    transfer_id,
                    direction: TransferDirection::Download,
                    reason: format!("Failed to create exclusive transfer directory: {err}"),
                });
                return;
            }
        };

        let mut seen_names: HashSet<String> = HashSet::new();
        let mut remote_files = Vec::new();
        let mut total_advertised: u64 = 0;

        for (idx, fd) in files.iter().enumerate() {
            let base_name = match sanitize_remote_filename(&fd.name) {
                Ok(n) => n,
                Err(reason) => {
                    tracing::warn!(reason = %reason, "Rejected unsafe remote filename");
                    let _ = std::fs::remove_dir(&transfer_dir);
                    let _ = self.worker_tx.try_send(SessionEvent::TransferFailed {
                        transfer_id,
                        direction: TransferDirection::Download,
                        reason,
                    });
                    return;
                }
            };

            if !seen_names.insert(base_name.to_ascii_lowercase()) {
                let _ = std::fs::remove_dir(&transfer_dir);
                let _ = self.worker_tx.try_send(SessionEvent::TransferFailed {
                    transfer_id,
                    direction: TransferDirection::Download,
                    reason: format!("Duplicate or case-colliding remote filename: {base_name}"),
                });
                return;
            }
            let candidate = base_name;

            let advertised_size = fd.file_size.unwrap_or(0);
            total_advertised = total_advertised.saturating_add(advertised_size);
            if total_advertised > MAX_TOTAL_TRANSFER_BYTES {
                let _ = std::fs::remove_dir(&transfer_dir);
                let _ = self.worker_tx.try_send(SessionEvent::TransferFailed {
                    transfer_id,
                    direction: TransferDirection::Download,
                    reason: "Total advertised transfer exceeds quota".into(),
                });
                return;
            }

            let local_path = transfer_dir.join(&candidate);
            remote_files.push(RemoteFile {
                index: idx,
                name: candidate,
                size: advertised_size,
                downloaded_bytes: 0,
                local_path,
                handle: None,
                owned_by_transfer: false,
            });
        }

        let prev_cancelled = {
            let mut inner = self.inner.lock().unwrap();
            let prev = Self::abort_download_locked(&mut inner);
            inner.remote_files = remote_files;
            inner.active_transfer_id = Some(transfer_id);
            inner.active_transfer_dir = Some(transfer_dir);
            prev
        };
        if let Some(prev_id) = prev_cancelled {
            let _ = self.worker_tx.try_send(SessionEvent::TransferCancelled {
                transfer_id: prev_id,
                direction: TransferDirection::Download,
            });
        }

        let _ = self.worker_tx.try_send(SessionEvent::TransferStarted {
            transfer_id,
            direction: TransferDirection::Download,
            file_count: files.len(),
            total_bytes: total_advertised,
        });

        let mut inner = self.inner.lock().unwrap();
        inner.active_lock_id = clip_data_id;
        inner.active_download_index = 0;

        let first_file_index = inner.remote_files.first().map(|f| f.index);
        if let Some(index) = first_file_index {
            let stream_id = inner.next_stream_id();
            inner.active_download_stream_id = Some(stream_id);
            inner.expected_response = Some(ExpectedResponseKind::Size);
            let req = FileContentsRequest {
                stream_id,
                index: index as i32,
                flags: FileContentsFlags::SIZE,
                position: 0,
                requested_size: 8,
                data_id: clip_data_id,
            };
            drop(inner);
            self.send_message(ClipboardMessage::SendFileContentsRequest(req));
        }
    }
}

#[cfg(test)]
mod outbound_file_tests {
    use super::*;
    use ironrdp_cliprdr::pdu::{
        Capabilities, ClipboardPdu, ClipboardProtocolVersion, FormatListResponse,
    };
    use ironrdp_cliprdr::CliprdrClient;
    use ironrdp_core::{decode, encode_vec};
    use ironrdp_svc::{SvcMessage, SvcProcessor};

    fn process(client: &mut CliprdrClient, pdu: ClipboardPdu<'_>) -> Vec<SvcMessage> {
        client.process(&encode_vec(&pdu).unwrap()).unwrap()
    }

    #[test]
    fn a_short_name_peer_gets_no_unusable_explorer_file_offer() {
        let (wire_tx, mut wire_rx) = mpsc::unbounded_channel();
        let (ui_tx, _ui_rx) = async_channel::bounded(4);
        let staging = PrivateStaging::create().unwrap();
        let root = staging.path().to_owned();
        let backend = ShellumiCliprdrBackend::new_with_staging(
            Arc::new(Mutex::new(Some(wire_tx))),
            ui_tx,
            Some(staging),
        );
        let mut client = CliprdrClient::new(Box::new(backend.clone()));
        process(
            &mut client,
            ClipboardPdu::Capabilities(Capabilities::new(
                ClipboardProtocolVersion::V2,
                ClipboardGeneralCapabilityFlags::STREAM_FILECLIP_ENABLED,
            )),
        );
        process(&mut client, ClipboardPdu::MonitorReady);
        let RdpInputEvent::Clipboard(ClipboardMessage::SendInitiateCopy(formats)) =
            wire_rx.try_recv().unwrap()
        else {
            panic!("expected empty format list")
        };
        client.initiate_copy(&formats).unwrap();
        process(
            &mut client,
            ClipboardPdu::FormatListResponse(FormatListResponse::Ok),
        );
        let error = backend
            .offer_files(&[], SessionIdentity::new(1, 2, 3), false, None)
            .unwrap_err();
        assert!(error.contains("long clipboard format names"));
        assert!(wire_rx.try_recv().is_err());

        // Plain text does not depend on long clipboard names.
        backend.set_local_text("sample".into());
        assert!(matches!(
            wire_rx.try_recv(),
            Ok(RdpInputEvent::Clipboard(
                ClipboardMessage::SendInitiateCopy(_)
            ))
        ));
        std::fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn explorer_file_offer_waits_for_its_own_acceptance_and_fences_locked_requests() {
        let (wire_tx, mut wire_rx) = mpsc::unbounded_channel();
        let (ui_tx, ui_rx) = async_channel::bounded(4);
        let staging = PrivateStaging::create().unwrap();
        let root = staging.path().to_owned();
        let source = root.join("résumé.txt");
        std::fs::write(&source, b"authorized contents").unwrap();
        let mut backend = ShellumiCliprdrBackend::new_with_staging(
            Arc::new(Mutex::new(Some(wire_tx))),
            ui_tx,
            Some(staging),
        )
        .with_file_clipboard_epoch(12);
        let mut client = CliprdrClient::new(Box::new(backend.clone()));
        let identity = SessionIdentity::new(11, 12, 13);
        assert!(backend
            .offer_files(std::slice::from_ref(&source), identity, true, None)
            .is_err());
        process(
            &mut client,
            ClipboardPdu::Capabilities(Capabilities::new(
                ClipboardProtocolVersion::V2,
                ClipboardGeneralCapabilityFlags::USE_LONG_FORMAT_NAMES
                    | ClipboardGeneralCapabilityFlags::STREAM_FILECLIP_ENABLED
                    | ClipboardGeneralCapabilityFlags::FILECLIP_NO_FILE_PATHS
                    | ClipboardGeneralCapabilityFlags::CAN_LOCK_CLIPDATA,
            )),
        );
        process(&mut client, ClipboardPdu::MonitorReady);
        let RdpInputEvent::Clipboard(ClipboardMessage::SendInitiateCopy(initial)) =
            wire_rx.try_recv().unwrap()
        else {
            panic!("expected initial empty offer")
        };
        client.initiate_copy(&initial).unwrap();
        process(
            &mut client,
            ClipboardPdu::FormatListResponse(FormatListResponse::Ok),
        );
        assert!(matches!(
            ui_rx.try_recv(),
            Ok(SessionEvent::FileClipboardReady {
                transport_epoch: 12
            })
        ));
        backend.set_local_text("separate text offer".into());
        let RdpInputEvent::Clipboard(ClipboardMessage::SendInitiateCopy(text)) =
            wire_rx.try_recv().unwrap()
        else {
            panic!("expected text offer")
        };
        client.initiate_copy(&text).unwrap();
        backend
            .offer_files(std::slice::from_ref(&source), identity, false, Some(77))
            .unwrap();
        let RdpInputEvent::Clipboard(ClipboardMessage::SendInitiateFileCopy(files)) =
            wire_rx.try_recv().unwrap()
        else {
            panic!("expected file offer")
        };
        let messages: Vec<SvcMessage> = client.initiate_file_copy(files).unwrap().into();
        let encoded = messages.last().unwrap().encode_unframed_pdu().unwrap();
        let ClipboardPdu::FormatList(list) = decode(&encoded).unwrap() else {
            panic!("expected file format list")
        };
        let formats = list.get_formats(true).unwrap();
        let format = formats
            .iter()
            .find(|f| f.name.as_ref() == Some(&ClipboardFormatName::FILE_LIST))
            .unwrap()
            .id;
        assert!(formats
            .iter()
            .any(|f| f.name.as_ref() == Some(&ClipboardFormatName::PREFERRED_DROP_EFFECT)));

        process(
            &mut client,
            ClipboardPdu::FormatListResponse(FormatListResponse::Ok),
        );
        assert!(
            ui_rx.try_recv().is_err(),
            "text acknowledgement must not paste files"
        );
        process(
            &mut client,
            ClipboardPdu::FormatListResponse(FormatListResponse::Ok),
        );
        assert!(
            matches!(ui_rx.try_recv(), Ok(SessionEvent::ClipboardFileOffer { identity: received, paste_after_offer: false, clipboard_sequence: Some(77), result: Ok(()) }) if received == identity)
        );

        let messages = process(
            &mut client,
            ClipboardPdu::FormatDataRequest(FormatDataRequest { format }),
        );
        let encoded = messages[0].encode_unframed_pdu().unwrap();
        let ClipboardPdu::FormatDataResponse(response) = decode(&encoded).unwrap() else {
            panic!("expected Explorer file metadata")
        };
        let descriptor = &response.to_file_list().unwrap().files[0];
        assert_eq!(descriptor.name, "résumé.txt");
        assert_eq!(descriptor.file_size, Some(19));
        assert!(descriptor.relative_path.is_none());

        process(&mut client, ClipboardPdu::LockData(LockDataId(29)));
        let request = FileContentsRequest {
            stream_id: 30,
            index: 0,
            flags: FileContentsFlags::RANGE,
            position: 0,
            requested_size: 19,
            data_id: Some(29),
        };
        process(
            &mut client,
            ClipboardPdu::FileContentsRequest(request.clone()),
        );
        let RdpInputEvent::Clipboard(ClipboardMessage::SendFileContentsResponse(response)) =
            wire_rx.try_recv().unwrap()
        else {
            panic!("expected authorized contents")
        };
        assert_eq!(response.data(), b"authorized contents");
        backend.set_policy(false, true);
        backend.on_file_contents_request(request);
        let RdpInputEvent::Clipboard(ClipboardMessage::SendFileContentsResponse(response)) =
            wire_rx.try_recv().unwrap()
        else {
            panic!("expected rejected file request")
        };
        assert!(response.is_error());
        std::fs::remove_dir_all(root).unwrap();
    }
}
