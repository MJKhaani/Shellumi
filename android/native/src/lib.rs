use base64::{engine::general_purpose::STANDARD_NO_PAD, Engine};
use jni::{objects::{JByteArray, JClass, JString}, sys::{jboolean, jint, jstring, JNI_FALSE, JNI_TRUE}, JNIEnv};
use serde::Serialize;
use shellumi_core::mobile::MobileFfiBridge;
use shellumi_terminal::{Terminal, TerminalEvent};
use ssh2::{HashType, Session};
use std::{
    io::{Read, Write, ErrorKind},
    net::{TcpStream, ToSocketAddrs},
    sync::{atomic::{AtomicBool, Ordering}, mpsc::{self, Receiver, SyncSender}, Arc, Mutex, OnceLock},
    thread,
    time::{Duration, Instant},
};
use zeroize::Zeroizing;

const MAX_INPUT: usize = 8192;
const MAX_PENDING: usize = 65536;
const DEADLINE: Duration = Duration::from_secs(12);

#[derive(Clone, Serialize)]
struct Snapshot {
    state: &'static str,
    message: String,
    fingerprint: String,
    screen: String,
}
impl Snapshot {
    fn new() -> Self {
        Self { state: "connecting", message: "Negotiating SSH".into(), fingerprint: String::new(), screen: String::new() }
    }
}
enum Command { Input(Zeroizing<Vec<u8>>), Resize(u32, u32) }
struct Active {
    snapshot: Arc<Mutex<Snapshot>>,
    cancel: Arc<AtomicBool>,
    done: Arc<AtomicBool>,
    input: SyncSender<Command>,
}
static ACTIVE: OnceLock<Mutex<Option<Active>>> = OnceLock::new();
fn active() -> &'static Mutex<Option<Active>> { ACTIVE.get_or_init(|| Mutex::new(None)) }
fn update(snapshot: &Mutex<Snapshot>, f: impl FnOnce(&mut Snapshot)) {
    if let Ok(mut state) = snapshot.lock() { f(&mut state); }
}
fn valid_pin(pin: &str) -> bool {
    pin.strip_prefix("SHA256:").and_then(|s| STANDARD_NO_PAD.decode(s).ok()).is_some_and(|b| b.len() == 32)
}
fn matches_pin(expected: &str, observed: &str) -> bool { valid_pin(expected) && expected == observed }
fn dimensions(cols: u32, rows: u32) -> (u32, u32) { (cols.clamp(20, 200), rows.clamp(5, 100)) }

struct SessionConfig<'a> {
    target: &'a str,
    pin: &'a str,
    password: Zeroizing<Vec<u8>>,
    cols: u32,
    rows: u32,
}

fn run_session(
    config: SessionConfig<'_>,
    snapshot: &Mutex<Snapshot>,
    cancel: &AtomicBool,
    commands: Receiver<Command>,
) -> Result<(), &'static str> {
    let SessionConfig { target, pin, password, cols, rows } = config;
    let parsed: serde_json::Value = serde_json::from_str(&MobileFfiBridge::parse_destination_json(target)).map_err(|_| "Destination validation failed")?;
    if parsed["ok"] != true { return Err("Invalid SSH destination"); }
    let data = &parsed["data"];
    let host = data["host"].as_str().ok_or("Missing host")?;
    let user = data["username"].as_str().ok_or("Missing username")?;
    let port = data["port"].as_u64().and_then(|v| u16::try_from(v).ok()).ok_or("Invalid port")?;
    if !pin.is_empty() && !valid_pin(pin) { return Err("Invalid SHA256 host fingerprint"); }
    let mut socket = None;
    let start = Instant::now();
    for addr in (host, port).to_socket_addrs().map_err(|_| "DNS lookup failed")?.take(16) {
        if cancel.load(Ordering::Acquire) { return Ok(()); }
        let remaining = DEADLINE.saturating_sub(start.elapsed());
        if remaining.is_zero() { break; }
        if let Ok(stream) = TcpStream::connect_timeout(&addr, remaining.min(Duration::from_secs(4))) {
            socket = Some(stream); break;
        }
    }
    let socket = socket.ok_or("TCP connection failed")?;
    let mut session = Session::new().map_err(|_| "SSH initialization failed")?;
    session.set_tcp_stream(socket);
    session.set_timeout(DEADLINE.as_millis() as u32);
    session.handshake().map_err(|_| "SSH handshake failed")?;
    let hash = session.host_key_hash(HashType::Sha256).ok_or("Server host key unavailable")?;
    let observed = format!("SHA256:{}", STANDARD_NO_PAD.encode(hash));
    update(snapshot, |s| s.fingerprint = observed.clone());
    if !matches_pin(pin, &observed) {
        return Err(if pin.is_empty() { "Unverified host: compare fingerprint through a trusted channel, then enter it and reconnect." }
            else { "HOST KEY MISMATCH: authentication refused. Investigate before changing the pin." });
    }
    if cancel.load(Ordering::Acquire) { return Ok(()); }
    let password_str = std::str::from_utf8(&password).map_err(|_| "Invalid password encoding")?;
    session.userauth_password(user, password_str).map_err(|_| "SSH password authentication failed")?;
    drop(password);
    if !session.authenticated() { return Err("SSH authentication rejected"); }
    if cancel.load(Ordering::Acquire) { return Ok(()); }
    let (cols, rows) = dimensions(cols, rows);
    let mut channel = session.channel_session().map_err(|_| "SSH channel failed")?;
    channel.handle_extended_data(ssh2::ExtendedData::Merge).map_err(|_| "SSH stream setup failed")?;
    channel.request_pty("xterm", None, Some((cols, rows, 0, 0))).map_err(|_| "Remote PTY refused")?;
    channel.shell().map_err(|_| "Remote shell refused")?;
    let mut terminal = Terminal::new(rows as usize, cols as usize);
    terminal.set_scrollback_limit(1000);
    session.set_blocking(false);
    update(snapshot, |s| { s.state = "connected"; s.message = "SSH shell connected".into(); });
    tracing::info!(event = "android_ssh_connected");
    let mut buf = [0u8; 8192];
    let mut pending = Zeroizing::new(Vec::<u8>::new());
    let mut resize = None;
    let mut last_progress = Instant::now();
    while !cancel.load(Ordering::Acquire) {
        for _ in 0..16 {
            match commands.try_recv() {
                Ok(Command::Input(bytes)) => {
                    if pending.len() + bytes.len() > MAX_PENDING { return Err("Input queue exceeded limit"); }
                    if pending.is_empty() { last_progress = Instant::now(); }
                    pending.extend_from_slice(&bytes);
                }
                Ok(Command::Resize(c, r)) => resize = Some(dimensions(c, r)),
                Err(mpsc::TryRecvError::Empty) => break,
                Err(mpsc::TryRecvError::Disconnected) => return Ok(()),
            }
        }
        if let Some((c, r)) = resize {
            match channel.request_pty_size(c, r, None, None) {
                Ok(()) => {
                    terminal.resize(r as usize, c as usize);
                    update(snapshot, |s| s.screen = terminal.screen_to_string());
                    resize = None;
                }
                Err(e) if e.code() == ssh2::ErrorCode::Session(-37) => {}
                Err(_) => return Err("Remote PTY resize failed"),
            }
        }
        if !pending.is_empty() {
            match channel.write(&pending) {
                Ok(n) if n > 0 => {
                    // Wipe sent bytes before removal; input can contain passwords.
                    pending[..n].fill(0);
                    pending.drain(..n);
                    last_progress = Instant::now();
                }
                Ok(_) => {}
                Err(e) if e.kind() == ErrorKind::WouldBlock => {}
                Err(_) => return Err("SSH input failed"),
            }
            if last_progress.elapsed() > DEADLINE { return Err("SSH input timed out"); }
        }
        match channel.read(&mut buf) {
            Ok(n) if n > 0 => {
                terminal.process_bytes(&buf[..n]);
                for event in terminal.drain_events() {
                    if let TerminalEvent::ProtocolReply(reply) = event {
                        if pending.len() + reply.len() > MAX_PENDING { return Err("Terminal reply queue exceeded limit"); }
                        if pending.is_empty() { last_progress = Instant::now(); }
                        pending.extend_from_slice(&reply);
                    }
                    // OSC clipboard and hyperlinks never trigger platform actions.
                }
                update(snapshot, |s| s.screen = terminal.screen_to_string());
            }
            Ok(_) if channel.eof() => break,
            Ok(_) => {}
            Err(e) if e.kind() == ErrorKind::WouldBlock => {}
            Err(_) => return Err("SSH output failed"),
        }
        thread::sleep(Duration::from_millis(12));
    }
    // Dropping channel and session closes the socket even if the peer is unreachable.
    Ok(())
}

fn jtext(env: &mut JNIEnv, value: &JString) -> Option<String> { env.get_string(value).ok().map(Into::into) }
fn jresult(env: &mut JNIEnv, text: &str) -> jstring {
    env.new_string(text).map(|s| s.into_raw()).unwrap_or(std::ptr::null_mut())
}
#[no_mangle]
pub extern "system" fn Java_org_shellumi_android_NativeBridge_validate(mut env: JNIEnv, _: JClass, target: JString) -> jstring {
    let result = jtext(&mut env, &target).map(|s| MobileFfiBridge::parse_destination_json(&s)).unwrap_or_else(|| "{\"ok\":false}".into());
    jresult(&mut env, &result)
}
#[no_mangle]
pub extern "system" fn Java_org_shellumi_android_NativeBridge_start(mut env: JNIEnv, _: JClass, target: JString, pin: JString, password: JByteArray, cols: jint, rows: jint) -> jboolean {
    let Some(target) = jtext(&mut env, &target) else { return JNI_FALSE; };
    let Some(pin) = jtext(&mut env, &pin) else { return JNI_FALSE; };
    let Ok(bytes) = env.convert_byte_array(&password) else { return JNI_FALSE; };
    let password = Zeroizing::new(bytes);
    if target.len() > 1024 || pin.len() > 128 || password.len() > MAX_INPUT { return JNI_FALSE; }
    let Ok(mut slot) = active().lock() else { return JNI_FALSE; };
    if slot.as_ref().is_some_and(|s| !s.done.load(Ordering::Acquire)) { return JNI_FALSE; }
    let snapshot = Arc::new(Mutex::new(Snapshot::new()));
    let cancel = Arc::new(AtomicBool::new(false));
    let done = Arc::new(AtomicBool::new(false));
    let (tx, rx) = mpsc::sync_channel(64);
    let (s, c, d) = (snapshot.clone(), cancel.clone(), done.clone());
    let (cols, rows) = dimensions(cols.max(0) as u32, rows.max(0) as u32);
    if thread::Builder::new().name("shellumi-ssh".into()).spawn(move || {
        let result = run_session(SessionConfig { target: &target, pin: &pin, password, cols, rows }, &s, &c, rx);
        update(&s, |state| {
            if c.load(Ordering::Acquire) || result.is_ok() {
                state.state = "disconnected"; state.message = "SSH session closed".into();
                if c.load(Ordering::Acquire) { state.screen.clear(); state.fingerprint.clear(); }
            } else if let Err(message) = result {
                tracing::warn!(event = "android_ssh_failed", reason = message);
                state.state = "error"; state.message = message.into();
            }
        });
        d.store(true, Ordering::Release);
    }).is_err() { return JNI_FALSE; }
    *slot = Some(Active { snapshot, cancel, done, input: tx });
    JNI_TRUE
}
#[no_mangle]
pub extern "system" fn Java_org_shellumi_android_NativeBridge_snapshot(mut env: JNIEnv, _: JClass) -> jstring {
    let value = active().lock().ok().and_then(|slot| {
        let state = slot.as_ref()?.snapshot.lock().ok()?;
        serde_json::to_string(&*state).ok()
    }).unwrap_or_else(|| "{\"state\":\"idle\",\"message\":\"No active session\",\"screen\":\"\",\"fingerprint\":\"\"}".into());
    jresult(&mut env, &value)
}
fn submit(command: Command) -> jboolean {
    if let Ok(slot) = active().lock() {
        if let Some(s) = slot.as_ref() {
            if !s.done.load(Ordering::Acquire) && !s.cancel.load(Ordering::Acquire) &&
                s.snapshot.lock().is_ok_and(|v| v.state == "connected") &&
                s.input.try_send(command).is_ok() { return JNI_TRUE; }
        }
    }
    JNI_FALSE
}
#[no_mangle]
pub extern "system" fn Java_org_shellumi_android_NativeBridge_send(env: JNIEnv, _: JClass, data: JByteArray) -> jboolean {
    let Ok(bytes) = env.convert_byte_array(&data) else { return JNI_FALSE; };
    let bytes = Zeroizing::new(bytes);
    if bytes.is_empty() || bytes.len() > MAX_INPUT { return JNI_FALSE; }
    submit(Command::Input(bytes))
}
#[no_mangle]
pub extern "system" fn Java_org_shellumi_android_NativeBridge_resize(_: JNIEnv, _: JClass, cols: jint, rows: jint) -> jboolean {
    submit(Command::Resize(cols.max(0) as u32, rows.max(0) as u32))
}
#[no_mangle]
pub extern "system" fn Java_org_shellumi_android_NativeBridge_stop(_: JNIEnv, _: JClass) {
    if let Ok(slot) = active().lock() {
        if let Some(s) = slot.as_ref() {
            s.cancel.store(true, Ordering::Release);
            update(&s.snapshot, |state| { state.screen.clear(); state.fingerprint.clear(); });
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn pins_are_exact_and_never_implicitly_trusted() {
        let a = format!("SHA256:{}", STANDARD_NO_PAD.encode([1u8; 32]));
        let b = format!("SHA256:{}", STANDARD_NO_PAD.encode([2u8; 32]));
        assert!(matches_pin(&a, &a));
        assert!(!matches_pin("", &a));
        assert!(!matches_pin(&a, &b));
        assert!(!matches_pin("SHA256:bad", "SHA256:bad"));
    }
    #[test]
    fn terminal_dimensions_are_bounded() {
        assert_eq!(dimensions(0, 0), (20, 5));
        assert_eq!(dimensions(u32::MAX, u32::MAX), (200, 100));
    }
}
