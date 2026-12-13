//! Short-lived in-memory handoff from an unlocked vault to an OpenSSH helper.
//! The child receives an ephemeral ticket, not the saved password.
use crate::{connection::is_askpass_secret_supported, SecretString};
use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine as _};
use ring::{
    aead::{Aad, LessSafeKey, Nonce, UnboundKey, AES_256_GCM},
    hmac,
    rand::{SecureRandom, SystemRandom},
};
use std::{
    io::{self, Read, Write},
    net::{Ipv4Addr, SocketAddrV4, TcpListener, TcpStream},
    sync::{
        atomic::{AtomicBool, Ordering},
        Arc, Weak,
    },
    thread,
    time::{Duration, Instant},
};
use zeroize::Zeroizing;

const PROOF_SIZE: usize = 32;
const NONCE_SIZE: usize = 12;
const MAX_PASSWORD: usize = 4096;
const MAX_CIPHERTEXT: usize = MAX_PASSWORD + 16;
const CLIENT_TIMEOUT: Duration = Duration::from_secs(1);
const MAX_LIFETIME: Duration = Duration::from_secs(120);
const CONTEXT: &[u8] = b"shellumi:ssh-password-handoff:v1";

fn denied() -> io::Error {
    io::Error::new(
        io::ErrorKind::PermissionDenied,
        "SSH password handoff unavailable",
    )
}

fn proof_key(ticket: &[u8]) -> hmac::Key {
    hmac::Key::new(hmac::HMAC_SHA256, ticket)
}

fn response_key(proof: &hmac::Key) -> io::Result<LessSafeKey> {
    let key = hmac::sign(proof, b"shellumi:ssh-password-handoff:response-key:v1");
    UnboundKey::new(&AES_256_GCM, key.as_ref())
        .map(LessSafeKey::new)
        .map_err(|_| denied())
}

fn set_timeouts(stream: &TcpStream) -> io::Result<()> {
    stream.set_read_timeout(Some(CLIENT_TIMEOUT))?;
    stream.set_write_timeout(Some(CLIENT_TIMEOUT))
}

/// Own this with the prepared, authorized launch. Dropping it revokes the ticket.
pub struct SshPasswordHandoff {
    port: u16,
    ticket: SecretString,
    cancelled: Arc<AtomicBool>,
}

impl SshPasswordHandoff {
    /// Prepare a single delivery. No password is written to disk or inherited in
    /// a process environment. The receiver must prove knowledge of the ticket.
    pub fn new(password: SecretString, lifetime: Duration) -> io::Result<Self> {
        let password_text = password.expose_secret();
        if !is_askpass_secret_supported(password_text)
            || password_text.len() > MAX_PASSWORD
            || lifetime.is_zero()
            || lifetime > MAX_LIFETIME
        {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "Invalid SSH handoff request",
            ));
        }
        let mut raw = Zeroizing::new([0u8; PROOF_SIZE]);
        SystemRandom::new()
            .fill(&mut raw[..])
            .map_err(|_| denied())?;
        let key = proof_key(&raw[..]);
        let ticket = SecretString::new(URL_SAFE_NO_PAD.encode(&raw[..]));
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0))?;
        let port = listener.local_addr()?.port();
        listener.set_nonblocking(true)?;
        let cancelled = Arc::new(AtomicBool::new(false));
        let worker_cancelled = Arc::clone(&cancelled);
        thread::Builder::new().name("shellumi-ssh-password-handoff".into()).spawn(move || {
            let deadline = Instant::now() + lifetime;
            while !worker_cancelled.load(Ordering::Acquire) && Instant::now() < deadline {
                match listener.accept() {
                    Ok((mut stream, _)) => {
                        // BSD-derived systems can inherit O_NONBLOCK from the
                        // listener. Use the bounded socket timeouts in answer().
                        if let Err(error) = stream.set_nonblocking(false) {
                            tracing::debug!(kind = ?error.kind(), "Could not configure SSH password handoff socket");
                            continue;
                        }
                        match answer(&mut stream, &key, &password, &worker_cancelled, deadline) {
                            Ok(()) => break,
                            Err(error) => {
                                tracing::debug!(kind = ?error.kind(), "SSH password handoff did not complete");
                            }
                        }
                    }
                    Err(error) if error.kind() == io::ErrorKind::WouldBlock => {
                        thread::sleep(Duration::from_millis(20));
                    }
                    Err(error) => {
                        tracing::debug!(kind = ?error.kind(), "SSH password handoff listener stopped");
                        break;
                    }
                }
            }
            worker_cancelled.store(true, Ordering::Release);
        })?;
        Ok(Self {
            port,
            ticket,
            cancelled,
        })
    }

    pub fn port(&self) -> u16 {
        self.port
    }

    /// The random single-use ticket can be passed to the designated helper.
    /// Treat it as sensitive and never log it or pass it on the command line.
    pub fn helper_ticket(&self) -> &SecretString {
        &self.ticket
    }

    pub fn revoke(&self) {
        self.cancelled.store(true, Ordering::Release);
    }
}

/// Does not extend the helper's lifetime or own the password.
#[derive(Clone, Debug)]
pub struct SshPasswordHandoffRevoker(Weak<AtomicBool>);

impl SshPasswordHandoffRevoker {
    pub fn revoke(&self) {
        if let Some(flag) = self.0.upgrade() {
            flag.store(true, Ordering::Release);
        }
    }

    pub fn is_active(&self) -> bool {
        self.0
            .upgrade()
            .is_some_and(|flag| !flag.load(Ordering::Acquire))
    }
}

impl SshPasswordHandoff {
    pub fn revoker(&self) -> SshPasswordHandoffRevoker {
        SshPasswordHandoffRevoker(Arc::downgrade(&self.cancelled))
    }
}

impl Drop for SshPasswordHandoff {
    fn drop(&mut self) {
        self.revoke();
    }
}

fn answer(
    stream: &mut TcpStream,
    key: &hmac::Key,
    password: &SecretString,
    cancelled: &AtomicBool,
    deadline: Instant,
) -> io::Result<()> {
    set_timeouts(stream)?;
    let mut challenge = [0; NONCE_SIZE];
    SystemRandom::new()
        .fill(&mut challenge)
        .map_err(|_| denied())?;
    stream.write_all(&challenge)?;
    let mut proof = [0; PROOF_SIZE];
    stream.read_exact(&mut proof)?;
    hmac::verify(key, &challenge, &proof).map_err(|_| denied())?;
    if cancelled.load(Ordering::Acquire) || Instant::now() >= deadline {
        return Err(denied());
    }
    let mut sealed = Zeroizing::new(password.expose_secret().as_bytes().to_vec());
    response_key(key)?
        .seal_in_place_append_tag(
            Nonce::assume_unique_for_key(challenge),
            Aad::from(CONTEXT),
            &mut *sealed,
        )
        .map_err(|_| denied())?;
    let size = u16::try_from(sealed.len()).map_err(|_| denied())?;
    stream.write_all(&size.to_be_bytes())?;
    stream.write_all(&sealed)
}

/// Read one password from loopback only. The SSH helper must match an ordinary
/// approved password prompt to the exact trusted destination before calling this.
pub fn receive_ssh_password(port: u16, ticket: &SecretString) -> io::Result<SecretString> {
    if ticket.expose_secret().len() != 43 {
        return Err(denied());
    }
    let raw = Zeroizing::new(
        URL_SAFE_NO_PAD
            .decode(ticket.expose_secret())
            .map_err(|_| denied())?,
    );
    if raw.len() != PROOF_SIZE {
        return Err(denied());
    }
    let key = proof_key(&raw);
    let address = SocketAddrV4::new(Ipv4Addr::LOCALHOST, port);
    let mut stream = TcpStream::connect_timeout(&address.into(), CLIENT_TIMEOUT)?;
    set_timeouts(&stream)?;
    let mut challenge = [0; NONCE_SIZE];
    stream.read_exact(&mut challenge)?;
    stream.write_all(hmac::sign(&key, &challenge).as_ref())?;
    let mut size = [0; 2];
    stream.read_exact(&mut size)?;
    let size = u16::from_be_bytes(size) as usize;
    if !(17..=MAX_CIPHERTEXT).contains(&size) {
        return Err(denied());
    }
    let mut sealed = Zeroizing::new(vec![0; size]);
    stream.read_exact(&mut sealed)?;
    let plaintext = response_key(&key)?
        .open_in_place(
            Nonce::assume_unique_for_key(challenge),
            Aad::from(CONTEXT),
            &mut sealed,
        )
        .map_err(|_| denied())?;
    let password = std::str::from_utf8(plaintext).map_err(|_| denied())?;
    if !is_askpass_secret_supported(password) {
        return Err(denied());
    }
    Ok(SecretString::new(password.to_owned()))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ssh_password_handoff_rejects_wrong_ticket_then_releases_only_once() {
        let password = SecretString::new("disposable-test password".into());
        let lease = SshPasswordHandoff::new(password.clone(), Duration::from_secs(10)).unwrap();
        let other = SecretString::new(URL_SAFE_NO_PAD.encode([51u8; PROOF_SIZE]));
        assert!(receive_ssh_password(lease.port(), &other).is_err());
        assert_eq!(
            receive_ssh_password(lease.port(), lease.helper_ticket()).unwrap(),
            password
        );
        assert!(receive_ssh_password(lease.port(), lease.helper_ticket()).is_err());
    }

    #[test]
    fn ssh_password_handoff_cannot_release_after_revocation() {
        let lease = SshPasswordHandoff::new(
            SecretString::new("disposable".into()),
            Duration::from_secs(10),
        )
        .unwrap();
        lease.revoke();
        assert!(receive_ssh_password(lease.port(), lease.helper_ticket()).is_err());
        assert!(SshPasswordHandoff::new(
            SecretString::new("bad\ninput".into()),
            Duration::from_secs(10)
        )
        .is_err());
    }
}
