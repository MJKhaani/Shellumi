//! A foreground-independent OpenSSH child and a single remote channel per pane.
use super::*;
use std::{
    io::Write,
    process::{Child, ChildStdin},
    sync::mpsc::{self, Receiver, RecvTimeoutError, Sender, SyncSender},
};

const CHECK_INTERVAL: Duration = Duration::from_millis(50);
const DIAGNOSTIC_LIMIT: usize = 4096;
type Sample = Result<(Instant, Counters), CollectError>;

#[derive(Clone)]
pub(super) struct BackgroundMonitor(Sender<SyncSender<Sample>>);

impl BackgroundMonitor {
    pub(super) fn start(
        plan: BackgroundProbe,
        cisco: bool,
        cancel: Arc<AtomicBool>,
    ) -> Result<Self, CollectError> {
        let (send, requests) = mpsc::channel::<SyncSender<Sample>>();
        std::thread::Builder::new()
            .name("ssh-resource-monitor".into())
            .spawn(move || {
                let mut session = None;
                while !cancel.load(Ordering::Acquire) {
                    let reply = match requests.recv_timeout(CHECK_INTERVAL) {
                        Ok(reply) => reply,
                        Err(RecvTimeoutError::Timeout) => continue,
                        Err(RecvTimeoutError::Disconnected) => break,
                    };
                    let sample = (|| {
                        if session.is_none() {
                            session = Some(Session::open(&plan, cisco, &cancel)?);
                        }
                        session.as_mut().expect("session opened").sample(&cancel)
                    })();
                    // A complete report with unrecognized counters remains
                    // synchronized at the shell prompt. Keep the transport to
                    // avoid re-authenticating or consuming another device login.
                    if sample
                        .as_ref()
                        .is_err_and(|error| *error != CollectError::InvalidMetrics)
                    {
                        session = None;
                    }
                    if reply.send(sample).is_err() {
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

    pub(super) fn sample(&self, cancel: &AtomicBool) -> Sample {
        if cancel.load(Ordering::Acquire) {
            return Err(CollectError::Cancelled);
        }
        let (send, result) = mpsc::sync_channel(1);
        self.0.send(send).map_err(|_| CollectError::Connection)?;
        result.recv().map_err(|_| CollectError::Connection)?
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
            stdout_closed: false,
            stderr_closed: false,
        })
    }

    fn sample(&mut self, cancel: &AtomicBool) -> Sample {
        if self.cisco {
            if self.prompt.is_empty() {
                let deadline = Instant::now() + CISCO_PROBE_TIMEOUT;
                let banner = self.frame(deadline, CISCO_MAX_OUTPUT, cancel, |bytes| {
                    cisco_prompt(bytes).is_some()
                })?;
                self.prompt = cisco_prompt(&banner)
                    .ok_or(CollectError::CiscoVersionUnknown)?
                    .to_vec();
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
        let deadline = Instant::now() + CISCO_PROBE_TIMEOUT;
        let mut report = Vec::new();
        for command in script.split_inclusive(|&byte| byte == b'\n') {
            self.write(command, cancel)?;
            let prompt = self.prompt.clone();
            let mut output = self.frame(
                deadline,
                CISCO_MAX_OUTPUT.saturating_sub(report.len()),
                cancel,
                |bytes| tail_line(bytes) == prompt,
            )?;
            let end = output
                .iter()
                .rposition(|&byte| byte == b'\n')
                .map_or(0, |index| index + 1);
            output.truncate(end);
            report.append(&mut output);
        }
        Ok(report)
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
                    if data.len() > limit.saturating_sub(output.len()) {
                        return Err(CollectError::BackgroundOutputLimit);
                    }
                    output.extend(data);
                    if complete(&output) {
                        return Ok(output);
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
