//! Runs a PTY or native serial port off the UI thread, streaming bounded output.
use shellumi_core::{open_serial_port, serial_device_identity, SerialConfig, SerialDeviceIdentity};
use shellumi_terminal::{PtySession, TerminalCommand};
use std::{
    io::{ErrorKind, Read, Write},
    sync::{
        atomic::{AtomicUsize, Ordering},
        mpsc, Arc, Mutex,
    },
    thread,
    time::{Duration, Instant},
};

pub const MAX_INPUT_QUEUE_BYTES: usize = 1024 * 1024; // 1 MiB byte budget
pub const MAX_PASTE_BYTES: usize = 512 * 1024; // 512 KiB max single paste

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum SessionInputError {
    QueueFull,
    Closed,
    PayloadTooLarge,
}

impl std::fmt::Display for SessionInputError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::QueueFull => write!(f, "Session input queue full (backpressure)."),
            Self::Closed => write!(f, "Session is closed."),
            Self::PayloadTooLarge => write!(f, "Input payload exceeds maximum allowed size."),
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum SshExitReason {
    RemoteClosed,
    RemoteDisconnect,
    NetworkReset,
    TimedOut,
    AuthenticationRejected,
    HostKeyRejected,
    Unknown,
}

/// A bounded tail from the merged PTY stream is only a diagnostic hint:
/// a remote program can print text indistinguishable from OpenSSH stderr.
fn ssh_exit_reason(tail: &[u8]) -> SshExitReason {
    let tail = String::from_utf8_lossy(tail);
    for line in tail
        .lines()
        .rev()
        .filter(|line| !line.trim().is_empty())
        .take(3)
    {
        let line = line.trim_end();
        if (line.contains("Connection to ") && line.ends_with(" closed by remote host."))
            || (line.starts_with("Connection closed by ") && line.contains(" port "))
        {
            return SshExitReason::RemoteClosed;
        }
        if line.starts_with("Received disconnect from ") {
            return SshExitReason::RemoteDisconnect;
        }
        if ["Connection reset by peer", "Broken pipe"]
            .iter()
            .any(|reason| line.ends_with(reason))
        {
            return SshExitReason::NetworkReset;
        }
        if ["Connection timed out", "Operation timed out"]
            .iter()
            .any(|reason| line.ends_with(reason))
        {
            return SshExitReason::TimedOut;
        }
        if line.ends_with("Host key verification failed.") {
            return SshExitReason::HostKeyRejected;
        }
        if line.contains("Permission denied (") && line.ends_with(").") {
            return SshExitReason::AuthenticationRejected;
        }
    }
    SshExitReason::Unknown
}

fn extend_ssh_tail(tail: &mut Vec<u8>, bytes: &[u8]) {
    const LIMIT: usize = 1024;
    if bytes.len() >= LIMIT {
        tail.clear();
        tail.extend_from_slice(&bytes[bytes.len() - LIMIT..]);
    } else {
        let dropped = (tail.len() + bytes.len()).saturating_sub(LIMIT);
        tail.drain(..dropped);
        tail.extend_from_slice(bytes);
    }
}

pub enum SessionEvent {
    Output(Vec<u8>),
    Error(String),
    Closed,
}

enum SessionCommand {
    Input(zeroize::Zeroizing<Vec<u8>>),
    #[allow(dead_code)]
    Resize(u16, u16),
    Close,
}

struct SerialWorker {
    identity: Arc<Mutex<Option<SerialDeviceIdentity>>>,
    handle: Option<thread::JoinHandle<()>>,
}

pub struct Session {
    commands: mpsc::SyncSender<SessionCommand>,
    queued_bytes: Arc<AtomicUsize>,
    pub events: async_channel::Receiver<SessionEvent>,
    serial: Option<SerialWorker>,
}

impl Session {
    pub fn start(command: TerminalCommand) -> Self {
        let (commands, incoming) = mpsc::sync_channel(256);
        let queued_bytes = Arc::new(AtomicUsize::new(0));
        let worker_queued_bytes = Arc::clone(&queued_bytes);
        let (outgoing, events) = async_channel::bounded(64);
        thread::spawn(move || {
            let mut pty = match PtySession::spawn(&command, 24, 80) {
                Ok(pty) => pty,
                Err(error) => {
                    let _ = outgoing.send_blocking(SessionEvent::Error(error.to_string()));
                    return;
                }
            };
            let mut reader = match pty.try_clone_reader() {
                Ok(reader) => reader,
                Err(error) => {
                    let _ = outgoing.send_blocking(SessionEvent::Error(error.to_string()));
                    return;
                }
            };
            let ssh = std::path::Path::new(&command.program)
                .file_name()
                .and_then(std::ffi::OsStr::to_str)
                .is_some_and(|name| {
                    name.eq_ignore_ascii_case("ssh") || name.eq_ignore_ascii_case("ssh.exe")
                });
            let (read_finished, read_result) = mpsc::sync_channel(1);
            let reader_events = outgoing.clone();
            thread::spawn(move || {
                let mut ssh_tail =
                    zeroize::Zeroizing::new(Vec::with_capacity(if ssh { 1024 } else { 0 }));
                let mut buffer = [0; 8192];
                loop {
                    match reader.read(&mut buffer) {
                        Ok(0) => break,
                        Ok(count) => {
                            if ssh {
                                extend_ssh_tail(&mut ssh_tail, &buffer[..count]);
                            }
                            if reader_events
                                .send_blocking(SessionEvent::Output(buffer[..count].to_vec()))
                                .is_err()
                            {
                                return;
                            }
                        }
                        Err(error) if error.kind() == std::io::ErrorKind::Interrupted => continue,
                        Err(_) => break,
                    }
                }
                if ssh {
                    let _ = read_finished.send(ssh_exit_reason(&ssh_tail));
                }
                let _ = reader_events.send_blocking(SessionEvent::Closed);
            });
            let exit_code = loop {
                match incoming.recv_timeout(std::time::Duration::from_millis(50)) {
                    Ok(command) => match command {
                        SessionCommand::Input(bytes) => {
                            let len = bytes.len();
                            worker_queued_bytes.fetch_sub(
                                len.min(worker_queued_bytes.load(Ordering::Relaxed)),
                                Ordering::Relaxed,
                            );
                            if let Err(error) = pty.write_all(&bytes) {
                                let _ =
                                    outgoing.send_blocking(SessionEvent::Error(error.to_string()));
                                break None;
                            }
                        }
                        SessionCommand::Resize(rows, cols) => {
                            if let Err(error) = pty.resize(rows, cols) {
                                let _ =
                                    outgoing.send_blocking(SessionEvent::Error(error.to_string()));
                            }
                        }
                        SessionCommand::Close => break None,
                    },
                    Err(mpsc::RecvTimeoutError::Timeout) => {
                        if let Ok(Some(status)) = pty.try_wait() {
                            break Some(status.exit_code());
                        }
                    }
                    Err(mpsc::RecvTimeoutError::Disconnected) => break None,
                }
            };
            // A reader-side EOF can notify the UI before the next worker poll.
            let exit_code = exit_code.or_else(|| {
                pty.try_wait()
                    .ok()
                    .flatten()
                    .map(|status| status.exit_code())
            });
            drop(pty); // Close ConPTY/master pipes before waiting for reader diagnostics.
            if ssh {
                let reason = read_result
                    .recv_timeout(Duration::from_millis(200))
                    .unwrap_or(SshExitReason::Unknown);
                tracing::info!(?reason, ?exit_code, "Foreground OpenSSH process ended");
            }
        });
        Self {
            commands,
            queued_bytes,
            events,
            serial: None,
        }
    }

    pub fn start_serial(config: SerialConfig) -> Self {
        Self::start_serial_inner(config, None)
    }

    pub fn start_serial_reconnect(config: SerialConfig, identity: SerialDeviceIdentity) -> Self {
        Self::start_serial_inner(config, Some(identity))
    }

    fn start_serial_inner(config: SerialConfig, expected: Option<SerialDeviceIdentity>) -> Self {
        let (commands, incoming) = mpsc::sync_channel(256);
        let queued_bytes = Arc::new(AtomicUsize::new(0));
        let worker_queued_bytes = Arc::clone(&queued_bytes);
        let (outgoing, events) = async_channel::bounded(64);
        let identity = Arc::new(Mutex::new(None));
        let stored_identity = Arc::clone(&identity);
        let worker = thread::spawn(move || {
            // Do not open a replacement on a recycled COM number/device path.
            if outgoing.is_closed() {
                return;
            }
            let initial = serial_device_identity(&config);
            if expected.is_some() && expected != initial {
                tracing::warn!(
                    "Serial reconnect refused: selected physical device could not be verified"
                );
                let _ = outgoing.send_blocking(SessionEvent::Error(
                    "The serial adapter is missing or has changed. Select the intended port before connecting.".into(),
                ));
                return;
            }
            if outgoing.is_closed() {
                return;
            }
            let mut port = match open_serial_port(&config) {
                Ok(port) => port,
                Err(error) => {
                    tracing::warn!(%error, "Could not start native serial session");
                    let _ = outgoing.send_blocking(SessionEvent::Error(error.to_string()));
                    return;
                }
            };
            let current = (!outgoing.is_closed() && initial.is_some())
                .then(|| serial_device_identity(&config))
                .flatten();
            if outgoing.is_closed() {
                return;
            }
            if initial.is_some() && current != initial {
                drop(port);
                tracing::warn!("Serial device changed while opening the port");
                let _ = outgoing.send_blocking(SessionEvent::Error(
                    "The serial adapter changed while opening. Select the intended port before connecting.".into(),
                ));
                return;
            }
            if let Ok(mut stored) = stored_identity.lock() {
                *stored = current;
            }
            tracing::debug!("Opened native serial session");
            let result = pump_serial(&mut port, &incoming, &worker_queued_bytes, &outgoing);
            // Free the device before presenting an event that enables restart.
            drop(port);
            let event = match result {
                Ok(()) => SessionEvent::Closed,
                Err(error) => {
                    tracing::warn!(%error, "Native serial session ended with an I/O error");
                    SessionEvent::Error(error.to_owned())
                }
            };
            let _ = outgoing.send_blocking(event);
            tracing::debug!("Closed native serial session");
        });
        Self {
            commands,
            queued_bytes,
            events,
            serial: Some(SerialWorker {
                identity,
                handle: Some(worker),
            }),
        }
    }

    pub fn serial_device_identity(&self) -> Option<SerialDeviceIdentity> {
        self.serial.as_ref()?.identity.lock().ok()?.clone()
    }

    /// The caller can join this worker off the UI thread before reopening.
    pub fn stop_serial(mut self) -> Option<thread::JoinHandle<()>> {
        let serial = self.serial.as_mut()?;
        self.events.close();
        serial.handle.take()
    }

    pub fn input(&self, bytes: Vec<u8>) -> Result<(), SessionInputError> {
        let bytes = zeroize::Zeroizing::new(bytes);
        let len = bytes.len();
        if len > MAX_PASTE_BYTES {
            return Err(SessionInputError::PayloadTooLarge);
        }
        let cur = self.queued_bytes.load(Ordering::Relaxed);
        if cur.saturating_add(len) > MAX_INPUT_QUEUE_BYTES {
            return Err(SessionInputError::QueueFull);
        }
        self.queued_bytes.fetch_add(len, Ordering::Relaxed);
        match self.commands.try_send(SessionCommand::Input(bytes)) {
            Ok(()) => Ok(()),
            Err(mpsc::TrySendError::Full(_)) => {
                self.queued_bytes.fetch_sub(len, Ordering::Relaxed);
                Err(SessionInputError::QueueFull)
            }
            Err(mpsc::TrySendError::Disconnected(_)) => {
                self.queued_bytes.fetch_sub(len, Ordering::Relaxed);
                Err(SessionInputError::Closed)
            }
        }
    }

    #[allow(dead_code)]
    pub fn resize(&self, rows: u16, cols: u16) -> Result<(), SessionInputError> {
        self.commands
            .try_send(SessionCommand::Resize(rows, cols))
            .map_err(|e| match e {
                mpsc::TrySendError::Full(_) => SessionInputError::QueueFull,
                mpsc::TrySendError::Disconnected(_) => SessionInputError::Closed,
            })
    }
}

impl Drop for Session {
    fn drop(&mut self) {
        if self.serial.is_some() {
            // Wakes bounded output even when GPUI holds a Receiver clone and
            // cannot drain it. Never block the UI while releasing a device.
            self.events.close();
        }
        let _ = self.commands.try_send(SessionCommand::Close);
    }
}

fn pump_serial(
    port: &mut (impl Read + Write),
    incoming: &mpsc::Receiver<SessionCommand>,
    queued_bytes: &AtomicUsize,
    outgoing: &async_channel::Sender<SessionEvent>,
) -> Result<(), &'static str> {
    let mut buffer = [0; 8192];
    let mut pending = None;
    const MAX_WRITE_CHUNK: usize = 2048;
    const WRITE_STALL_LIMIT: Duration = Duration::from_secs(5);

    while !outgoing.is_closed() {
        if pending.is_none() {
            match incoming.try_recv() {
                Ok(SessionCommand::Input(bytes)) => {
                    if !bytes.is_empty() {
                        pending = Some((bytes, 0usize, Instant::now()));
                    }
                }
                Ok(SessionCommand::Resize(_, _)) | Err(mpsc::TryRecvError::Empty) => (),
                Ok(SessionCommand::Close) | Err(mpsc::TryRecvError::Disconnected) => return Ok(()),
            }
        }
        if let Some((bytes, offset, progress)) = pending.as_mut() {
            let end = offset.saturating_add(MAX_WRITE_CHUNK).min(bytes.len());
            match port.write(&bytes[*offset..end]) {
                Ok(count) if count > 0 => {
                    *offset += count;
                    *progress = Instant::now();
                }
                Ok(_) => (),
                Err(error)
                    if matches!(
                        error.kind(),
                        ErrorKind::TimedOut | ErrorKind::Interrupted | ErrorKind::WouldBlock
                    ) => {}
                Err(error) => {
                    tracing::debug!(kind = ?error.kind(), "Serial write failed");
                    return Err(
                        "The serial write failed. Check whether the adapter is still connected.",
                    );
                }
            }
            if *offset == bytes.len() {
                queued_bytes.fetch_sub(bytes.len(), Ordering::Relaxed);
                pending = None;
            } else if progress.elapsed() >= WRITE_STALL_LIMIT {
                return Err(
                    "The serial write stalled. Check the adapter and flow-control settings.",
                );
            }
        }
        match port.read(&mut buffer) {
            Ok(0) => {
                // Some platform/driver combinations report timeouts as a
                // successful zero-length read rather than TimedOut.
                thread::sleep(Duration::from_millis(5));
            }
            Ok(count) => {
                if outgoing
                    .send_blocking(SessionEvent::Output(buffer[..count].to_vec()))
                    .is_err()
                {
                    return Ok(());
                }
            }
            Err(error)
                if matches!(
                    error.kind(),
                    ErrorKind::TimedOut | ErrorKind::Interrupted | ErrorKind::WouldBlock
                ) => {}
            Err(error) => {
                tracing::debug!(kind = ?error.kind(), "Serial read failed");
                return Err(
                    "The serial connection ended. Check whether the adapter is still connected.",
                );
            }
        }
    }
    Ok(())
}

#[cfg(test)]
mod serial_pump_tests {
    use super::*;

    #[derive(Default)]
    struct ScriptedDevice {
        writes: Vec<u8>,
        first_read: bool,
    }

    impl Read for ScriptedDevice {
        fn read(&mut self, buffer: &mut [u8]) -> std::io::Result<usize> {
            if self.first_read {
                return Err(std::io::ErrorKind::BrokenPipe.into());
            }
            self.first_read = true;
            buffer[..3].copy_from_slice(b"OK\r");
            Ok(3)
        }
    }

    impl Write for ScriptedDevice {
        fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
            self.writes.extend_from_slice(bytes);
            Ok(bytes.len())
        }

        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }

    #[test]
    fn native_serial_worker_preserves_raw_bytes_and_stops_on_disconnect() {
        let (input, incoming) = mpsc::sync_channel(2);
        let (outgoing, events) = async_channel::bounded(2);
        let queued = AtomicUsize::new(4);
        input
            .send(SessionCommand::Input(zeroize::Zeroizing::new(vec![
                b'x', 0, 3, 13,
            ])))
            .unwrap();
        let mut device = ScriptedDevice::default();
        assert!(pump_serial(&mut device, &incoming, &queued, &outgoing).is_err());
        assert_eq!(device.writes, [b'x', 0, 3, 13]);
        assert_eq!(queued.load(Ordering::Relaxed), 0);
        assert!(matches!(events.try_recv(), Ok(SessionEvent::Output(bytes)) if bytes == b"OK\r"));

        events.close();
        assert!(pump_serial(&mut device, &incoming, &queued, &outgoing).is_ok());
    }
}

#[cfg(test)]
mod ssh_exit_tests {
    use super::*;

    #[test]
    fn classifies_split_openssh_disconnect_without_retaining_the_transcript() {
        let mut tail = Vec::new();
        extend_ssh_tail(&mut tail, &[b'x'; 4096]);
        extend_ssh_tail(
            &mut tail,
            b"switch#Connection to 192.0.2.1 closed by remote ",
        );
        extend_ssh_tail(&mut tail, b"host.\r\nConnection to 192.0.2.1 closed.\r\n");
        assert_eq!(tail.len(), 1024);
        assert_eq!(ssh_exit_reason(&tail), SshExitReason::RemoteClosed);
        assert_eq!(
            ssh_exit_reason(b"Connection closed by 192.0.2.1 port 22\n"),
            SshExitReason::RemoteClosed
        );
    }

    #[test]
    fn classifies_only_known_diagnostics_and_leaves_other_exits_unknown() {
        for (output, expected) in [
            (
                "Received disconnect from 192.0.2.1 port 22: 11: private reason",
                SshExitReason::RemoteDisconnect,
            ),
            (
                "Read from remote host 192.0.2.1: Connection reset by peer",
                SshExitReason::NetworkReset,
            ),
            (
                "ssh: connect to host 192.0.2.1 port 22: Connection timed out",
                SshExitReason::TimedOut,
            ),
            (
                "Host key verification failed.",
                SshExitReason::HostKeyRejected,
            ),
            (
                "operator@192.0.2.1: Permission denied (publickey,password).",
                SshExitReason::AuthenticationRejected,
            ),
            (
                "Last login: note mentioning a closed connection",
                SshExitReason::Unknown,
            ),
            ("Connection to 192.0.2.1 closed.", SshExitReason::Unknown),
        ] {
            assert_eq!(ssh_exit_reason(output.as_bytes()), expected);
        }
    }
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;

    #[test]
    fn streams_output_from_a_real_pty() {
        let session = Session::start(TerminalCommand::new("/bin/echo").arg("session output"));
        let mut output = Vec::new();
        loop {
            match session.events.recv_blocking().unwrap() {
                SessionEvent::Output(bytes) => output.extend(bytes),
                SessionEvent::Closed => break,
                SessionEvent::Error(error) => panic!("{error}"),
            }
        }
        assert!(String::from_utf8_lossy(&output).contains("session output"));
    }

    #[test]
    fn sends_input_to_a_real_pty_and_receives_response() {
        let session = Session::start(
            TerminalCommand::new("/bin/sh")
                .args(["-c", "read line; printf 'response:%s\\n' \"$line\""]),
        );
        session.input(b"hello\r".to_vec()).unwrap();
        let mut output = Vec::new();
        loop {
            match session.events.recv_blocking().unwrap() {
                SessionEvent::Output(bytes) => output.extend(bytes),
                SessionEvent::Closed => break,
                SessionEvent::Error(error) => panic!("{error}"),
            }
        }
        assert!(String::from_utf8_lossy(&output).contains("response:hello"));
    }

    #[test]
    fn resizes_session_without_error() {
        let session = Session::start(TerminalCommand::new("/bin/echo").arg("resizing"));
        assert!(session.resize(30, 100).is_ok());
    }

    #[test]
    fn rejects_oversized_payload_without_closing_session() {
        let session = Session::start(TerminalCommand::new("/bin/echo").arg("ok"));
        let err = session.input(vec![b'a'; MAX_PASTE_BYTES + 1]).unwrap_err();
        assert_eq!(err, SessionInputError::PayloadTooLarge);
    }
}
