//! Device-local lifecycle for explicitly started, window-owned SSH forwards.
use crate::process::background_command;
use crate::PortForwardRule;
use std::collections::{HashMap, VecDeque};
use std::io::{BufRead, BufReader, Read, Write};
use std::process::{Child, ChildStdin, Stdio};
use std::time::{Duration, Instant, SystemTime};
use uuid::Uuid;

pub const WORKER_FLAG: &str = "--shellumi-tunnel-worker";

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Status {
    Stopped,
    Starting,
    Listening,
    Unconfirmed,
    Stopping,
    CleanupUnknown,
    Failed,
}

impl Status {
    pub fn label(self) -> &'static str {
        match self {
            Self::Stopped => "Stopped",
            Self::Starting => "Starting",
            Self::Listening => "Listening",
            Self::Unconfirmed => "Listener unconfirmed",
            Self::Stopping => "Stopping",
            Self::CleanupUnknown => "Shutdown unconfirmed",
            Self::Failed => "Failed",
        }
    }

    pub fn blocks_replacement(self) -> bool {
        self.active() || self == Self::CleanupUnknown
    }

    pub fn active(self) -> bool {
        matches!(
            self,
            Self::Starting | Self::Listening | Self::Unconfirmed | Self::Stopping
        )
    }
}

#[derive(Clone, Copy)]
pub struct Event {
    pub time: SystemTime,
    pub message: &'static str,
}

struct Entry {
    token: Uuid,
    status: Status,
    log: VecDeque<Event>,
    control: Option<ChildStdin>,
}

impl Entry {
    fn note(&mut self, message: &'static str) {
        if self.log.len() >= 32 {
            self.log.pop_front();
        }
        self.log.push_back(Event {
            time: SystemTime::now(),
            message,
        });
        tracing::info!(tunnel_run = %self.token, status = ?self.status, "{message}");
    }
}

#[derive(Default)]
pub struct TunnelRuntime {
    entries: HashMap<(String, i64), Entry>,
    scope_change: Option<(String, String, String)>,
}

pub enum VaultChange {
    Waiting,
    Ready { vault: String, name: String },
    Blocked,
    Idle,
}

impl TunnelRuntime {
    pub fn request_scope_change(
        &mut self,
        current: &str,
        vault: String,
        name: String,
    ) -> VaultChange {
        if current == vault {
            self.scope_change = None;
            return VaultChange::Ready { vault, name };
        }
        self.scope_change = Some((current.into(), vault, name));
        self.poll_scope_change(current)
    }

    pub fn poll_scope_change(&mut self, current: &str) -> VaultChange {
        if !self
            .scope_change
            .as_ref()
            .is_some_and(|(from, _, _)| from == current)
        {
            return VaultChange::Idle;
        }
        if self.cleanup_unconfirmed(current) {
            self.scope_change = None;
            return VaultChange::Blocked;
        }
        if self.drain_scope(current) {
            if let Some((_, vault, name)) = self.scope_change.take() {
                return VaultChange::Ready { vault, name };
            }
        }
        VaultChange::Waiting
    }

    pub fn status(&self, vault: &str, id: i64) -> Status {
        self.entries
            .get(&(vault.into(), id))
            .map_or(Status::Stopped, |e| e.status)
    }

    pub fn log(&self, vault: &str, id: i64) -> impl Iterator<Item = Event> + '_ {
        self.entries
            .get(&(vault.into(), id))
            .into_iter()
            .flat_map(|e| e.log.iter().rev().copied())
    }

    pub fn begin(&mut self, vault: &str, id: i64) -> Option<Uuid> {
        if self.scope_change.is_some() {
            return None;
        }
        let entry = self
            .entries
            .entry((vault.into(), id))
            .or_insert_with(|| Entry {
                token: Uuid::nil(),
                status: Status::Stopped,
                log: VecDeque::new(),
                control: None,
            });
        if entry.status.blocks_replacement() {
            return None;
        }
        entry.token = Uuid::new_v4();
        entry.status = Status::Starting;
        entry.note("Resolving SSH gateway and trust.");
        Some(entry.token)
    }

    pub fn is_starting(&self, vault: &str, id: i64, token: Uuid) -> bool {
        self.entries
            .get(&(vault.into(), id))
            .is_some_and(|entry| entry.token == token && entry.status == Status::Starting)
    }

    pub fn attach(&mut self, vault: &str, id: i64, token: Uuid, control: ChildStdin) -> bool {
        if !self.is_starting(vault, id, token) {
            return false;
        }
        if let Some(entry) = self.entries.get_mut(&(vault.into(), id)) {
            entry.control = Some(control);
            true
        } else {
            false
        }
    }

    pub fn stop(&mut self, vault: &str, id: i64) {
        if let Some(entry) = self.entries.get_mut(&(vault.into(), id)) {
            Self::stop_entry(entry);
        }
    }

    fn stop_entry(entry: &mut Entry) {
        if entry.status.active() && entry.status != Status::Stopping {
            entry.status = if entry.control.take().is_some() {
                Status::Stopping
            } else {
                Status::Stopped
            };
            entry.note(if entry.status == Status::Stopping {
                "Shutdown requested."
            } else {
                "Canceled before SSH started."
            });
        }
    }

    /// Start a vault transition. Only pending starts and processes in this owner
    /// and vault are stopped. Do not commit the new scope until this returns true.
    fn cleanup_unconfirmed(&self, vault: &str) -> bool {
        self.entries
            .iter()
            .any(|((scope, _), entry)| scope == vault && entry.status == Status::CleanupUnknown)
    }

    pub fn drain_scope(&mut self, vault: &str) -> bool {
        let mut drained = true;
        for ((owner_vault, _), entry) in &mut self.entries {
            if owner_vault == vault {
                Self::stop_entry(entry);
                drained &= !entry.status.blocks_replacement();
            }
        }
        drained
    }

    pub fn update(&mut self, vault: &str, id: i64, token: Uuid, update: Update) {
        let Some(entry) = self.entries.get_mut(&(vault.into(), id)) else {
            return;
        };
        if entry.token != token || !entry.status.active() {
            return;
        }
        let message = match update {
            Update::Listening if entry.status == Status::Starting => {
                entry.status = Status::Listening;
                "SSH authenticated and acknowledged this listener."
            }
            Update::Unconfirmed if entry.status == Status::Starting => {
                entry.status = Status::Unconfirmed;
                "This OpenSSH backend cannot confirm listener readiness."
            }
            Update::Failure(reason) => {
                if entry.status == Status::Stopping {
                    // The worker is still being reaped. Do not publish stopped
                    // or release a vault transition until the process is gone.
                    return;
                }
                entry.note(reason.label());
                return;
            }
            Update::Exited { requested, cleaned } => {
                entry.control = None;
                entry.status = if !cleaned {
                    Status::CleanupUnknown
                } else if requested && entry.status == Status::Stopping {
                    Status::Stopped
                } else {
                    Status::Failed
                };
                match entry.status {
                    Status::Stopped => "SSH worker shut down.",
                    Status::CleanupUnknown => "Lost the supervisor before it confirmed shutdown. Check the listener before restarting.",
                    _ => "SSH connection ended.",
                }
            }
            _ => return,
        };
        entry.note(message);
    }

    pub fn start_failed(&mut self, vault: &str, id: i64, token: Uuid, reason: &'static str) {
        if let Some(entry) = self.entries.get_mut(&(vault.into(), id)) {
            if entry.token == token && entry.status == Status::Starting && entry.control.is_none() {
                entry.status = Status::Failed;
                entry.note(reason);
            }
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Failure {
    Launch,
    Auth,
    Trust,
    Bind,
    Refused,
    Timeout,
    Transport,
}

impl Failure {
    fn label(self) -> &'static str {
        match self {
            Self::Launch => "Could not start the supervised OpenSSH process.",
            Self::Auth => "SSH authentication failed. Check the gateway identity.",
            Self::Trust => "SSH gateway identity could not be verified.",
            Self::Bind => "The listener could not bind. The address or port may be in use.",
            Self::Refused => "SSH did not accept the requested forwarding rule.",
            Self::Timeout => "SSH did not establish the forward before the deadline.",
            Self::Transport => "The SSH connection was lost or could not be established.",
        }
    }
    fn code(self) -> &'static str {
        match self {
            Self::Launch => "launch",
            Self::Auth => "auth",
            Self::Trust => "trust",
            Self::Bind => "bind",
            Self::Refused => "refused",
            Self::Timeout => "timeout",
            Self::Transport => "transport",
        }
    }
}

#[derive(Clone, Copy)]
pub enum Update {
    Listening,
    Unconfirmed,
    Failure(Failure),
    Exited { requested: bool, cleaned: bool },
}

impl Update {
    fn from_line(line: &str) -> Option<Self> {
        Some(match line {
            "listening" => Self::Listening,
            "unconfirmed" => Self::Unconfirmed,
            "launch" => Self::Failure(Failure::Launch),
            "auth" => Self::Failure(Failure::Auth),
            "trust" => Self::Failure(Failure::Trust),
            "bind" => Self::Failure(Failure::Bind),
            "refused" => Self::Failure(Failure::Refused),
            "timeout" => Self::Failure(Failure::Timeout),
            "transport" => Self::Failure(Failure::Transport),
            _ => return None,
        })
    }
}

pub struct Worker {
    child: Child,
    #[cfg(windows)]
    _job: Job,
}

impl Worker {
    /// Returns a pipe owned by the vault scope. Closing it is the sole stop
    /// protocol. The worker will not spawn SSH until it has received GO.
    pub fn spawn(
        args: &[String],
        rule: &PortForwardRule,
        env: &[(String, String)],
    ) -> std::io::Result<(Self, ChildStdin)> {
        let (flag, value) = rule.openssh_argument();
        let mut command = background_command(std::env::current_exe()?);
        command
            .arg(WORKER_FLAG)
            .arg(flag)
            .arg(value)
            .args(args)
            .envs(env.iter().map(|(k, v)| (k, v)))
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::null());
        #[cfg(windows)]
        let job = Job::new()?;
        let mut child = command.spawn()?;
        let setup = (|| {
            #[cfg(windows)]
            job.assign(&child)?;
            let mut pipe = child
                .stdin
                .take()
                .ok_or_else(|| std::io::Error::other("worker stdin unavailable"))?;
            pipe.write_all(b"G")?;
            Ok(pipe)
        })();
        match setup {
            Ok(pipe) => Ok((
                Self {
                    child,
                    #[cfg(windows)]
                    _job: job,
                },
                pipe,
            )),
            Err(error) => {
                let _ = child.kill();
                let _ = child.wait();
                Err(error)
            }
        }
    }

    pub fn run(mut self, send: impl Fn(Update)) {
        if let Some(out) = self.child.stdout.take() {
            for line in BufReader::new(out).lines().map_while(Result::ok) {
                if let Some(update) = Update::from_line(&line) {
                    send(update);
                }
            }
        }
        let code = self.child.wait().ok().and_then(|status| status.code());
        // On Windows, closing the job also kills remaining SSH descendants.
        drop(self);
        send(Update::Exited {
            requested: code == Some(0),
            cleaned: matches!(code, Some(0 | 2)),
        });
    }
}

#[cfg(windows)]
struct Job(windows_sys::Win32::Foundation::HANDLE);
#[cfg(windows)]
// SAFETY: Owned, non-inherited handle; only this Job closes it.
unsafe impl Send for Job {}

#[cfg(windows)]
impl Job {
    fn new() -> std::io::Result<Self> {
        use windows_sys::Win32::System::JobObjects::*;
        // SAFETY: no inheritable security attributes or name; all fields except
        // the documented limit flag are left zero.
        unsafe {
            let handle = CreateJobObjectW(std::ptr::null(), std::ptr::null());
            if handle.is_null() {
                return Err(std::io::Error::last_os_error());
            }
            let job = Self(handle);
            let mut limits: JOBOBJECT_EXTENDED_LIMIT_INFORMATION = std::mem::zeroed();
            limits.BasicLimitInformation.LimitFlags = JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE;
            if SetInformationJobObject(
                handle,
                JobObjectExtendedLimitInformation,
                (&limits as *const JOBOBJECT_EXTENDED_LIMIT_INFORMATION).cast(),
                std::mem::size_of_val(&limits) as u32,
            ) == 0
            {
                return Err(std::io::Error::last_os_error());
            }
            Ok(job)
        }
    }

    fn assign(&self, child: &Child) -> std::io::Result<()> {
        use std::os::windows::io::AsRawHandle;
        use windows_sys::Win32::System::JobObjects::AssignProcessToJobObject;
        // SAFETY: both handles are owned and live for this call.
        if unsafe { AssignProcessToJobObject(self.0, child.as_raw_handle().cast()) } == 0 {
            Err(std::io::Error::last_os_error())
        } else {
            Ok(())
        }
    }
}

#[cfg(windows)]
impl Drop for Job {
    fn drop(&mut self) {
        // SAFETY: this is the unique owner of the handle.
        unsafe { windows_sys::Win32::Foundation::CloseHandle(self.0) };
    }
}

fn notify(line: &str) {
    let mut out = std::io::stdout().lock();
    let _ = writeln!(out, "{line}").and_then(|()| out.flush());
}

fn classify(line: &str) -> Option<Failure> {
    if line.contains("Permission denied") {
        Some(Failure::Auth)
    } else if line.contains("Host key verification failed") {
        Some(Failure::Trust)
    } else if line.contains("Address already in use") || line.contains("cannot listen to port") {
        Some(Failure::Bind)
    } else if line.contains("forwarding failed") {
        Some(Failure::Refused)
    } else if line.contains("Connection timed out") {
        Some(Failure::Timeout)
    } else if line.contains("Connection closed")
        || line.contains("Connection refused")
        || line.contains("Broken pipe")
        || line.contains("Connection reset")
    {
        Some(Failure::Transport)
    } else {
        None
    }
}

/// Entrypoint for the desktop binary, before opening GPUI or loading any vault.
pub fn worker_main() -> i32 {
    let mut args = std::env::args().skip(2);
    let Some(flag) = args
        .next()
        .filter(|s| matches!(s.as_str(), "-L" | "-R" | "-D"))
    else {
        return 2;
    };
    let Some(spec) = args.next() else {
        return 2;
    };
    let args: Vec<_> = args.collect();
    let mut go = [0];
    if std::io::stdin().read_exact(&mut go).is_err() || go[0] != b'G' {
        return 0;
    }
    let (closed, watch) = std::sync::mpsc::channel::<()>();
    std::thread::spawn(move || {
        let _ = std::io::copy(&mut std::io::stdin(), &mut std::io::sink());
        let _ = closed.send(());
    });
    #[cfg(unix)]
    let Ok(directory) = tempfile::Builder::new().prefix("sh-tun").tempdir_in("/tmp") else {
        notify(Failure::Launch.code());
        return 2;
    };
    #[cfg(unix)]
    let socket = directory.path().join("s");
    let mut ssh = background_command("ssh");
    if std::env::var("SHELLUMI_ASKPASS_MODE").as_deref() != Ok("1") {
        ssh.env("SSH_ASKPASS_REQUIRE", "never")
            .args(["-o", "BatchMode=yes"]);
    }
    ssh.args([
        "-F",
        "none",
        "-N",
        "-T",
        "-o",
        "ExitOnForwardFailure=yes",
        "-o",
        "ForkAfterAuthentication=no",
        "-o",
        "ControlPersist=no",
        "-o",
        "ConnectTimeout=15",
        "-o",
        "ServerAliveInterval=15",
        "-o",
        "ServerAliveCountMax=3",
        "-o",
        "StrictHostKeyChecking=yes",
        "-o",
        "ForwardAgent=no",
        "-o",
        "ForwardX11=no",
    ]);
    #[cfg(unix)]
    {
        use std::os::unix::process::CommandExt;
        ssh.process_group(0).arg("-M").arg("-S").arg(&socket);
    }
    #[cfg(windows)]
    ssh.args(["-o", "ControlMaster=no"]).arg(&flag).arg(&spec);
    let Ok(mut child) = ssh
        .args(&args)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .spawn()
    else {
        notify(Failure::Launch.code());
        return 2;
    };
    let stderr = child.stderr.take();
    let (send, errors) = std::sync::mpsc::sync_channel(8);
    if let Some(stderr) = stderr {
        std::thread::spawn(move || {
            // Bound line storage even if a gateway emits a huge banner. Raw
            // stderr must never be copied into logs or the GUI.
            let mut line = Vec::with_capacity(1024);
            let mut reader = BufReader::new(stderr);
            let mut byte = [0];
            while reader.read_exact(&mut byte).is_ok() {
                if byte[0] == b'\n' {
                    if let Ok(s) = std::str::from_utf8(&line) {
                        if let Some(reason) = classify(s) {
                            let _ = send.try_send(reason);
                        }
                    }
                    line.clear();
                } else if line.len() < 1024 {
                    line.push(byte[0]);
                }
            }
        });
    }
    let deadline = Instant::now() + Duration::from_secs(30);
    let mut announced = false;
    let mut diagnostic = None;
    let (stopped, reason) = loop {
        while let Ok(reason) = errors.try_recv() {
            diagnostic = Some(reason);
        }
        if !matches!(
            watch.recv_timeout(Duration::from_millis(100)),
            Err(std::sync::mpsc::RecvTimeoutError::Timeout)
        ) {
            break (true, None);
        }
        // On Unix, don't reap the group leader until cleanup. A reaped
        // process group ID with no members could be reused by another process.
        match exited(&mut child) {
            Ok(true) | Err(_) => break (false, Some(diagnostic.unwrap_or(Failure::Transport))),
            Ok(false) => {}
        }
        #[cfg(unix)]
        if !announced && socket.exists() {
            // A private, authenticated OpenSSH control channel positively
            // acknowledges listener setup, including server approval for -R.
            match request_forward(&socket, &flag, &spec, &watch) {
                Ok(true) => {
                    notify("listening");
                    announced = true;
                }
                Ok(false) => break (true, None),
                Err(reason) => break (false, Some(reason)),
            }
        }
        #[cfg(windows)]
        if !announced {
            notify("unconfirmed");
            announced = true;
        }
        if !announced && Instant::now() >= deadline {
            break (false, Some(Failure::Timeout));
        }
    };
    let cleaned = terminate(&mut child);
    if let Some(reason) = reason {
        notify(reason.code());
    }
    if !cleaned {
        1
    } else if stopped {
        0
    } else {
        2
    }
}

#[cfg(unix)]
fn exited(child: &mut Child) -> std::io::Result<bool> {
    let mut info = std::mem::MaybeUninit::<libc::siginfo_t>::zeroed();
    // SAFETY: observes only the directly owned child, without reaping it.
    let result = unsafe {
        libc::waitid(
            libc::P_PID,
            child.id(),
            info.as_mut_ptr(),
            libc::WEXITED | libc::WNOHANG | libc::WNOWAIT,
        )
    };
    if result != 0 {
        return Err(std::io::Error::last_os_error());
    }
    // SAFETY: info is zero-initialized and waitid succeeded.
    Ok(unsafe { info.assume_init().si_pid() } != 0)
}

#[cfg(windows)]
fn exited(child: &mut Child) -> std::io::Result<bool> {
    child.try_wait().map(|status| status.is_some())
}

fn terminate(child: &mut Child) -> bool {
    #[cfg(unix)]
    {
        // SAFETY: SSH leads a private process group and is still unreaped.
        unsafe { libc::kill(-(child.id() as i32), libc::SIGKILL) };
    }
    #[cfg(windows)]
    let _ = child.kill();
    child.wait().is_ok()
}

#[cfg(unix)]
fn request_forward(
    socket: &std::path::Path,
    flag: &str,
    spec: &str,
    watch: &std::sync::mpsc::Receiver<()>,
) -> Result<bool, Failure> {
    let mut request = background_command("ssh")
        .args(["-F", "none", "-S"])
        .arg(socket)
        .args(["-O", "forward", flag, spec, "--", "localhost"])
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .map_err(|_| Failure::Launch)?;
    let deadline = Instant::now() + Duration::from_secs(10);
    loop {
        match request.try_wait() {
            Ok(Some(exit)) => {
                return if exit.success() {
                    Ok(true)
                } else {
                    Err(Failure::Refused)
                }
            }
            Err(_) => break,
            Ok(None) => {}
        }
        match watch.recv_timeout(Duration::from_millis(50)) {
            Err(std::sync::mpsc::RecvTimeoutError::Timeout) if Instant::now() < deadline => {}
            Err(std::sync::mpsc::RecvTimeoutError::Timeout) => break,
            _ => {
                let _ = request.kill();
                let _ = request.wait();
                return Ok(false);
            }
        }
    }
    let _ = request.kill();
    let _ = request.wait();
    Err(Failure::Timeout)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn canceled_start_cannot_be_resurrected_after_scope_drain() {
        let mut runtime = TunnelRuntime::default();
        let stale = runtime.begin("a", 1).unwrap();
        let b = runtime.begin("b", 1).unwrap();
        assert!(runtime.begin("a", 1).is_none());
        assert!(runtime.drain_scope("a"));
        assert!(!runtime.is_starting("a", 1, stale));
        assert!(runtime.is_starting("b", 1, b));
        let fresh = runtime.begin("a", 1).unwrap();
        runtime.update(
            "a",
            1,
            stale,
            Update::Exited {
                requested: false,
                cleaned: true,
            },
        );
        assert!(runtime.is_starting("a", 1, fresh));
        runtime.update("a", 1, fresh, Update::Listening);
        assert_eq!(runtime.status("a", 1), Status::Listening);
    }

    #[test]
    fn diagnostic_protocol_does_not_accept_raw_remote_text() {
        assert!(Update::from_line("auth attacker-controlled output").is_none());
        assert_eq!(
            classify("bind [127.0.0.1]:2310: Address already in use"),
            Some(Failure::Bind)
        );
        assert_eq!(
            classify("operator@host: Permission denied (publickey)."),
            Some(Failure::Auth)
        );
    }
}
