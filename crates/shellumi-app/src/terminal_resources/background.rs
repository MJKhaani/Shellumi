//! A foreground-independent OpenSSH child and a single remote channel per pane.
use super::*;
use std::{
    io::Write,
    process::{Child, ChildStdin},
    sync::mpsc::{self, Receiver, RecvTimeoutError, Sender, SyncSender},
};

const CHECK_INTERVAL: Duration = Duration::from_millis(50);
const DIAGNOSTIC_LIMIT: usize = 4096;
const CISCO_LINE_LIMIT: usize = 4096;
const CISCO_WIRE_LIMIT: usize = 8 * 1024 * 1024;
const CISCO_MEMORY_TIMEOUT: Duration = Duration::from_secs(4);
const CISCO_PROMPT_RECOVERY: Duration = Duration::from_secs(2);

type Sample = Result<(Instant, Counters), CollectError>;
type ObservedSample = (Option<CiscoOs>, Sample);

#[derive(Clone)]
pub(super) struct BackgroundMonitor(Sender<SyncSender<ObservedSample>>);

impl BackgroundMonitor {
    pub(super) fn start(
        plan: BackgroundProbe,
        cisco: bool,
        cancel: Arc<AtomicBool>,
    ) -> Result<Self, CollectError> {
        let (send, requests) = mpsc::channel::<SyncSender<ObservedSample>>();
        std::thread::Builder::new()
            .name("ssh-resource-monitor".into())
            .spawn(move || {
                let mut session = None;
                let mut skip_cisco_memory = false;
                while !cancel.load(Ordering::Acquire) {
                    let reply = match requests.recv_timeout(CHECK_INTERVAL) {
                        Ok(reply) => reply,
                        Err(RecvTimeoutError::Timeout) => continue,
                        Err(RecvTimeoutError::Disconnected) => break,
                    };
                    let sample = (|| {
                        if session.is_none() {
                            let mut opened = Session::open(&plan, cisco, &cancel)?;
                            opened.skip_cisco_memory = skip_cisco_memory;
                            session = Some(opened);
                        }
                        session.as_mut().expect("session opened").sample(&cancel)
                    })();
                    // A complete report with unrecognized counters remains
                    // synchronized at the shell prompt. Keep the transport to
                    // avoid re-authenticating or consuming another device login.
                    let desynchronized = session.as_ref().is_some_and(|session| {
                        skip_cisco_memory = session.skip_cisco_memory;
                        session.cisco_desynchronized
                    });
                    let os = session.as_ref().and_then(|session| session.os);
                    if desynchronized
                        || sample
                            .as_ref()
                            .is_err_and(|error| *error != CollectError::InvalidMetrics)
                    {
                        session = None;
                    }
                    if reply.send((os, sample)).is_err() {
                        break;
                    }
                }
            })
            .map_err(|error| {
                tracing::debug!(kind = ?error.kind(), "Could not start SSH monitoring worker");
                CollectError::Connection
            })?;
        Ok(Self(send))
    }

    pub(super) fn sample(&self, cancel: &AtomicBool) -> ObservedSample {
        if cancel.load(Ordering::Acquire) {
            return (None, Err(CollectError::Cancelled));
        }
        let (send, result) = mpsc::sync_channel(1);
        if self.0.send(send).is_err() {
            return (None, Err(CollectError::Connection));
        }
        result
            .recv()
            .unwrap_or((None, Err(CollectError::Connection)))
    }
}

enum Event {
    Data(Vec<u8>),
    Diagnostic(Vec<u8>),
    Eof(bool),
}

fn read_pipe(mut pipe: impl Read, sender: SyncSender<Event>, stderr: bool) {
    let mut bytes = [0; 4096];
    loop {
        match pipe.read(&mut bytes) {
            Ok(0) => break,
            Ok(length) => {
                let data = bytes[..length].to_vec();
                let event = if stderr {
                    Event::Diagnostic(data)
                } else {
                    Event::Data(data)
                };
                if sender.send(event).is_err() {
                    return;
                }
            }
            Err(error) if error.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(error) => {
                tracing::debug!(kind = ?error.kind(), stderr, "SSH monitor output pipe closed");
                break;
            }
        }
    }
    let _ = sender.send(Event::Eof(stderr));
}

struct Session {
    child: Child,
    stdin: ChildStdin,
    events: Receiver<Event>,
    diagnostic: Vec<u8>,
    credentials: Option<crate::askpass::ProcessCredentials>,
    cisco: bool,
    prompt: Vec<u8>,
    os: Option<CiscoOs>,
    skip_cisco_memory: bool,
    cisco_desynchronized: bool,
    stdout_closed: bool,
    stderr_closed: bool,
}

impl Session {
    fn open(
        plan: &BackgroundProbe,
        cisco: bool,
        cancel: &AtomicBool,
    ) -> Result<Self, CollectError> {
        if cancel.load(Ordering::Acquire) {
            return Err(CollectError::Cancelled);
        }
        let credentials = plan.process_credentials(cancel)?;
        let mut command = shellumi_core::process::background_command("ssh");
        if cisco {
            command
                .arg("-tt")
                .args(plan.args.iter().filter(|arg| arg.as_str() != "-T"))
                .env("TERM", "dumb");
        } else {
            command.args(plan.args.iter()).arg("sh -s");
        }
        let mut child = command
            .env_remove("SSH_ASKPASS")
            .env("SSH_ASKPASS_REQUIRE", "never")
            .envs(
                credentials
                    .as_ref()
                    .map_or(plan.environment.as_ref(), |value| value.environment())
                    .iter()
                    .map(|(key, value)| (key, value)),
            )
            .env("LC_ALL", "C")
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .map_err(|error| {
                tracing::debug!(kind = ?error.kind(), "Could not launch dedicated OpenSSH monitor");
                CollectError::Connection
            })?;
        let (Some(stdin), Some(stdout), Some(stderr)) =
            (child.stdin.take(), child.stdout.take(), child.stderr.take())
        else {
            let _ = child.kill();
            let _ = child.wait();
            return Err(CollectError::Connection);
        };
        let (sender, events) = mpsc::sync_channel(16);
        let out = sender.clone();
        std::thread::spawn(move || read_pipe(stdout, out, false));
        std::thread::spawn(move || read_pipe(stderr, sender, true));
        tracing::debug!(cisco, "Started dedicated SSH monitoring process");
        Ok(Self {
            child,
            stdin,
            events,
            diagnostic: Vec::new(),
            credentials,
            cisco,
            prompt: Vec::new(),
            os: None,
            skip_cisco_memory: false,
            cisco_desynchronized: false,
            stdout_closed: false,
            stderr_closed: false,
        })
    }

    fn sample(&mut self, cancel: &AtomicBool) -> Sample {
        if self.cisco {
            if self.prompt.is_empty() {
                let (_, prompt) =
                    self.cisco_frame(None, CISCO_MAX_OUTPUT, "login", CISCO_PROBE_TIMEOUT, cancel)?;
                self.prompt = prompt;
                self.credentials = None;
                let report = self.cisco_report(b"terminal length 0\n", cancel)?;
                if cisco_command_denied(&report) {
                    return Err(CollectError::CiscoCommandsUnavailable);
                }
            }
            // Preserve the already verified platform even if this sample is empty.
            let mut os = self.os;
            let sample = collect_cisco_from(&mut os, |script| self.cisco_report(script, cancel));
            self.os = os;
            sample
        } else {
            collect_from(|command| self.posix_report(command, cancel))
        }
    }

    fn posix_report(
        &mut self,
        command: &'static str,
        cancel: &AtomicBool,
    ) -> Result<Vec<u8>, CollectError> {
        let marker = format!("shellumi-end-{}", uuid::Uuid::new_v4().simple());
        let success = format!("\n{marker}:ok\n");
        let failure = format!("\n{marker}:failed\n");
        // Run the fixed probe in a subshell so it cannot change the state of
        // the enclosing monitor shell. Emit the marker on a line of its own.
        let script = format!(
            "if ( {command} ); then printf '\\n%s:ok\\n' '{marker}'; else printf '\\n%s:failed\\n' '{marker}'; fi\n"
        );
        self.write(script.as_bytes(), cancel)?;
        let mut report = self.frame(
            Instant::now() + PROBE_TIMEOUT,
            MAX_OUTPUT + failure.len(),
            cancel,
            |bytes| bytes.ends_with(success.as_bytes()) || bytes.ends_with(failure.as_bytes()),
        )?;
        self.credentials = None;
        if report.ends_with(failure.as_bytes()) {
            return Err(CollectError::RemoteCommand);
        }
        report.truncate(report.len() - success.len());
        if report.len() > MAX_OUTPUT {
            return Err(CollectError::InvalidMetrics);
        }
        Ok(report)
    }

    fn cisco_report(
        &mut self,
        script: &'static [u8],
        cancel: &AtomicBool,
    ) -> Result<Vec<u8>, CollectError> {
        let mut report = Vec::new();
        for command in script.split_inclusive(|&byte| byte == b'\n') {
            let memory = command == cisco::IOS_XE_MEMORY;
            if memory && self.skip_cisco_memory {
                continue;
            }
            self.write(command, cancel)?;
            let prompt = self.prompt.clone();
            // All command text is an allowlisted static string.
            let phase = std::str::from_utf8(command)
                .unwrap_or("unknown")
                .trim_ascii();
            let result = self.cisco_frame(
                Some(&prompt),
                CISCO_MAX_OUTPUT.saturating_sub(report.len()),
                phase,
                if memory {
                    CISCO_MEMORY_TIMEOUT
                } else {
                    CISCO_PROBE_TIMEOUT
                },
                cancel,
            );
            match result {
                Ok((mut output, _)) => report.append(&mut output),
                Err(CollectError::Timeout | CollectError::BackgroundOutputLimit) if memory => {
                    // CPU and ports were already collected. Interrupt only the
                    // isolated SSH child; never send bytes to the user's PTY.
                    self.skip_cisco_memory = true;
                    self.write(b"\x03", cancel)?;
                    match self.cisco_frame(
                        Some(&prompt),
                        0,
                        "recover IOS XE memory prompt",
                        CISCO_PROMPT_RECOVERY,
                        cancel,
                    ) {
                        Ok(_) => {}
                        Err(CollectError::Cancelled) => return Err(CollectError::Cancelled),
                        Err(_) => self.cisco_desynchronized = true,
                    }
                    tracing::debug!(
                        prompt_recovered = !self.cisco_desynchronized,
                        "Disabled unresponsive IOS XE memory probe for this monitor"
                    );
                    break;
                }
                Err(error) => return Err(error),
            }
        }
        Ok(report)
    }

    fn cisco_frame(
        &mut self,
        expected: Option<&[u8]>,
        retain_limit: usize,
        phase: &str,
        timeout: Duration,
        cancel: &AtomicBool,
    ) -> Result<(Vec<u8>, Vec<u8>), CollectError> {
        let mut frame = CiscoFrame::default();
        let result = self.read_frame(Instant::now() + timeout, cancel, |bytes| {
            frame.push(bytes, expected, retain_limit)
        });
        if let Err(reason) = &result {
            tracing::debug!(
                phase,
                ?reason,
                wire_bytes = frame.wire_bytes,
                retained_bytes = frame.report.len(),
                "Dedicated Cisco SSH command did not finish"
            );
        }
        result
    }

    fn write(&mut self, script: &[u8], cancel: &AtomicBool) -> Result<(), CollectError> {
        if cancel.load(Ordering::Acquire) {
            return Err(CollectError::Cancelled);
        }
        // Scripts are fixed, small and serial. A broken pipe is followed by
        // an EOF on the output readers; retain the classified SSH diagnostic.
        if let Err(error) = self.stdin.write_all(script) {
            tracing::debug!(kind = ?error.kind(), "SSH monitoring input pipe closed");
        }
        Ok(())
    }

    fn frame(
        &mut self,
        deadline: Instant,
        limit: usize,
        cancel: &AtomicBool,
        complete: impl Fn(&[u8]) -> bool,
    ) -> Result<Vec<u8>, CollectError> {
        let mut output = Vec::new();
        self.read_frame(deadline, cancel, |data| {
            if data.len() > limit.saturating_sub(output.len()) {
                return Err(CollectError::BackgroundOutputLimit);
            }
            output.extend(data);
            Ok(complete(&output).then(|| std::mem::take(&mut output)))
        })
    }

    fn read_frame<T>(
        &mut self,
        deadline: Instant,
        cancel: &AtomicBool,
        mut push: impl FnMut(&[u8]) -> Result<Option<T>, CollectError>,
    ) -> Result<T, CollectError> {
        loop {
            if cancel.load(Ordering::Acquire) {
                return Err(CollectError::Cancelled);
            }
            if self.stdout_closed && self.stderr_closed {
                return Err(self.closed_error());
            }
            let remaining = deadline.saturating_duration_since(Instant::now());
            if remaining.is_zero() {
                return Err(CollectError::Timeout);
            }
            match self.events.recv_timeout(CHECK_INTERVAL.min(remaining)) {
                Ok(Event::Data(data)) => {
                    if let Some(frame) = push(&data)? {
                        return Ok(frame);
                    }
                }
                Ok(Event::Diagnostic(data)) => {
                    self.diagnostic.extend(
                        data.into_iter()
                            .take(DIAGNOSTIC_LIMIT.saturating_sub(self.diagnostic.len())),
                    );
                }
                Ok(Event::Eof(true)) => self.stderr_closed = true,
                Ok(Event::Eof(false)) => self.stdout_closed = true,
                Err(RecvTimeoutError::Timeout) => {}
                Err(RecvTimeoutError::Disconnected) => return Err(self.closed_error()),
            }
        }
    }

    fn closed_error(&mut self) -> CollectError {
        let detail = String::from_utf8_lossy(&self.diagnostic);
        if [
            "Permission denied",
            "Host key verification failed",
            "REMOTE HOST IDENTIFICATION HAS CHANGED",
            "SSH credential helper",
        ]
        .iter()
        .any(|reason| detail.contains(reason))
        {
            return CollectError::BackgroundAuthentication;
        }
        // A remote shell exiting between polls is a dropped connection;
        // retry on the normal backoff. Explicit channel/exec denial stops it.
        probe_failure(None, &detail)
    }
}

impl Drop for Session {
    fn drop(&mut self) {
        if !matches!(self.child.try_wait(), Ok(Some(_))) {
            let _ = self.child.kill();
            if let Err(error) = self.child.wait() {
                tracing::debug!(kind = ?error.kind(), "Could not reap dedicated SSH monitor");
            }
        }
        tracing::debug!("Closed dedicated SSH monitoring process");
    }
}

fn tail_line(bytes: &[u8]) -> &[u8] {
    let line = bytes
        .rsplit(|&byte| byte == b'\n')
        .next()
        .unwrap_or_default();
    line.trim_ascii_end()
}

/// A prompt is only an output boundary, never sent back as command text.
fn cisco_prompt(bytes: &[u8]) -> Option<&[u8]> {
    let line = tail_line(bytes);
    let Some((b'#' | b'>', name)) = line.split_last() else {
        return None;
    };
    (!name.is_empty()
        && name.len() <= 128
        && name.iter().all(|byte| {
            byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'-' | b'_' | b':' | b'/')
        }))
    .then_some(line)
}

type CompletedCiscoFrame = (Vec<u8>, Vec<u8>);

#[derive(Default)]
struct CiscoFrame {
    report: Vec<u8>,
    line: Vec<u8>,
    overlong: bool,
    wire_bytes: usize,
}

impl CiscoFrame {
    fn push(
        &mut self,
        input: &[u8],
        expected: Option<&[u8]>,
        retain_limit: usize,
    ) -> Result<Option<CompletedCiscoFrame>, CollectError> {
        self.wire_bytes = self.wire_bytes.saturating_add(input.len());
        if self.wire_bytes > CISCO_WIRE_LIMIT {
            return Err(CollectError::BackgroundOutputLimit);
        }
        for piece in input.split_inclusive(|&byte| byte == b'\n') {
            let complete = piece.last() == Some(&b'\n');
            if !self.overlong {
                if piece.len() > CISCO_LINE_LIMIT.saturating_sub(self.line.len()) {
                    self.overlong = true;
                    self.line.clear();
                } else {
                    self.line.extend_from_slice(piece);
                }
            }
            if complete {
                if retain_limit != 0 && !self.overlong && cisco::report_line_relevant(&self.line) {
                    if self.line.len() > retain_limit.saturating_sub(self.report.len()) {
                        return Err(CollectError::BackgroundOutputLimit);
                    }
                    self.report.extend_from_slice(&self.line);
                }
                self.line.clear();
                self.overlong = false;
            }
        }
        let prompt = if self.overlong {
            None
        } else if let Some(expected) = expected {
            (self.line.trim_ascii_end() == expected).then_some(expected)
        } else {
            cisco_prompt(&self.line)
        };
        Ok(prompt.map(|prompt| (std::mem::take(&mut self.report), prompt.to_vec())))
    }
}

fn cisco_command_denied(report: &[u8]) -> bool {
    String::from_utf8_lossy(report).lines().any(|line| {
        let line = line.trim().to_ascii_lowercase();
        line.starts_with("% invalid")
            || line.starts_with("% authorization")
            || line.starts_with("% incomplete")
            || line.contains("permission denied")
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cisco_frame_bounds_retained_lines_and_matches_a_split_prompt() {
        let mut frame = CiscoFrame::default();
        let prompt = b"switch#";
        let junk = [b'x'; CISCO_LINE_LIMIT];
        for _ in 0..270 {
            assert_eq!(frame.push(&junk, Some(prompt), 256).unwrap(), None);
        }
        assert!(frame.wire_bytes > 1024 * 1024);
        let head = b"\r\nPort InOctets InUcastPkts\r\nGi1/0/1 55 2\r\nswit";
        assert_eq!(frame.push(head, Some(prompt), 256).unwrap(), None);
        let (report, parsed_prompt) = frame.push(b"ch# ", Some(prompt), 256).unwrap().unwrap();
        assert_eq!(report, b"Port InOctets InUcastPkts\r\nGi1/0/1 55 2\r\n");
        assert_eq!(parsed_prompt, prompt);
        let mut frame = CiscoFrame::default();
        assert_eq!(
            frame.push(b"Port OutOctets OutUcastPkts\n", Some(prompt), 1),
            Err(CollectError::BackgroundOutputLimit)
        );
        frame.wire_bytes = CISCO_WIRE_LIMIT;
        assert_eq!(
            frame.push(b"x", Some(prompt), 256),
            Err(CollectError::BackgroundOutputLimit)
        );
    }

    #[test]
    fn cisco_prompt_recognizes_an_unterminated_prompt_not_a_report_line() {
        for input in [
            b"banner\r\nSW0.Core.3850L3# ".as_slice(),
            b"SW0.Core.3850L3#",
        ] {
            assert_eq!(cisco_prompt(input), Some(b"SW0.Core.3850L3#".as_slice()));
        }
        for input in [
            b"banner\r\nSW0.Core.3850L3".as_slice(),
            b"SW0.Core.3850L3#show version",
            b"documentation ends with #",
            b"SW0.Core.3850L3#\r\n",
            b"switch(config)#",
        ] {
            assert_eq!(cisco_prompt(input), None);
        }
    }
}
