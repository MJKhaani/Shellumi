//! Vault envelope codec for independently encrypted OpenSSH software keys.
//!
//! The private section is never decrypted here. The clear public section
//! identifies the candidate; OpenSSH still has to unlock and authenticate it.

use base64::{
    engine::general_purpose::{STANDARD, STANDARD_NO_PAD},
    Engine,
};
use uuid::Uuid;
use zeroize::Zeroizing;

use crate::{identity::compute_sha256_fingerprint, sync::EncryptedEnvelope, VaultCipher};

/// Maximum armored key size accepted at import, including line endings.
pub const MAX_ARMORED_KEY_BYTES: usize = 64 * 1024;
const MAX_CIPHERTEXT_BASE64: usize = (MAX_ARMORED_KEY_BYTES + 16).div_ceil(3) * 4;
const BEGIN: &str = "-----BEGIN OPENSSH PRIVATE KEY-----";
const END: &str = "-----END OPENSSH PRIVATE KEY-----";

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum VaultSshKeyError {
    UnsupportedKey,
    InvalidBinding,
    Envelope,
}

impl std::fmt::Display for VaultSshKeyError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            Self::UnsupportedKey => "Invalid or unsupported encrypted OpenSSH software key",
            Self::InvalidBinding => "Invalid portable SSH key identity or fingerprint",
            Self::Envelope => "Could not seal or authenticate portable SSH key",
        })
    }
}

impl std::error::Error for VaultSshKeyError {}

/// Public metadata. Neither ciphertext nor private key data is included.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct EncryptedSshKeyInfo {
    pub algorithm: &'static str,
    pub fingerprint: String,
}

struct Reader<'a>(&'a [u8]);

impl<'a> Reader<'a> {
    fn u32(&mut self) -> Option<u32> {
        let (bytes, rest) = self.0.split_at_checked(4)?;
        self.0 = rest;
        Some(u32::from_be_bytes(bytes.try_into().ok()?))
    }

    fn string(&mut self) -> Option<&'a [u8]> {
        let length = usize::try_from(self.u32()?).ok()?;
        let (bytes, rest) = self.0.split_at_checked(length)?;
        self.0 = rest;
        Some(bytes)
    }

    fn done(&self) -> bool {
        self.0.is_empty()
    }
}

/// Read a canonical positive SSH mpint, discarding the required sign byte.
fn positive(bytes: &[u8]) -> Option<&[u8]> {
    match bytes {
        [0, first, ..] if first & 0x80 != 0 => Some(&bytes[1..]),
        [first, ..] if *first > 0 && first & 0x80 == 0 => Some(bytes),
        _ => None,
    }
}

fn software_algorithm(blob: &[u8]) -> Option<&'static str> {
    let mut wire = Reader(blob);
    let algorithm = match wire.string()? {
        b"ssh-ed25519" if wire.string()?.len() == 32 => "ssh-ed25519",
        b"ssh-rsa" => {
            let exponent = positive(wire.string()?)?;
            let modulus = positive(wire.string()?)?;
            let bits = modulus.len() * 8 - modulus[0].leading_zeros() as usize;
            if exponent.len() > 4
                || exponent.last()? & 1 == 0
                || (exponent.len() == 1 && exponent[0] < 3)
                || !(2048..=16384).contains(&bits)
                || modulus.last()? & 1 == 0
            {
                return None;
            }
            "ssh-rsa"
        }
        // Keep the first allowlist narrow. Hardware, legacy, and other
        // software key types can still use their original local file.
        _ => return None,
    };
    wire.done().then_some(algorithm)
}

fn inspect(bytes: &[u8]) -> Option<EncryptedSshKeyInfo> {
    if bytes.len() > MAX_ARMORED_KEY_BYTES {
        return None;
    }
    let mut lines = std::str::from_utf8(bytes).ok()?.lines();
    if lines.next()? != BEGIN {
        return None;
    }

    let mut b64 = Zeroizing::new(String::with_capacity(bytes.len()));
    loop {
        let line = lines.next()?;
        if line == END {
            break;
        }
        if line.is_empty() || line.len() > 256 {
            return None;
        }
        b64.push_str(line);
    }
    if lines.next().is_some() {
        return None;
    }
    // A malformed or unencrypted candidate could contain raw private bytes.
    // Allocate the zeroizing buffer before decoding so failures wipe it too.
    let mut decoded = Zeroizing::new(vec![0; base64::decoded_len_estimate(b64.len())]);
    let len = STANDARD.decode_slice(b64.as_bytes(), &mut decoded).ok()?;
    let mut wire = Reader(decoded[..len].strip_prefix(b"openssh-key-v1\0")?);
    if wire.string()? != b"aes256-ctr" || wire.string()? != b"bcrypt" {
        return None;
    }
    let mut bcrypt = Reader(wire.string()?);
    if bcrypt.string()?.len() != 16 || !(16..=256).contains(&bcrypt.u32()?) || !bcrypt.done() {
        return None;
    }
    if wire.u32()? != 1 {
        return None;
    }
    let public = wire.string()?;
    let algorithm = software_algorithm(public)?;
    let encrypted = wire.string()?;
    if encrypted.len() < 32 || encrypted.len() % 16 != 0 || !wire.done() {
        return None;
    }
    Some(EncryptedSshKeyInfo {
        algorithm,
        fingerprint: compute_sha256_fingerprint(public),
    })
}

/// Inspect an explicitly selected encrypted OpenSSH key. Only the default
/// aes256-ctr/bcrypt container and software Ed25519 or RSA are supported.
/// This validates structure and bounded parameters, not the passphrase or
/// encrypted private section; only OpenSSH can validate those when unlocked.
pub fn inspect_encrypted_ssh_key(bytes: &[u8]) -> Result<EncryptedSshKeyInfo, VaultSshKeyError> {
    inspect(bytes).ok_or_else(|| {
        tracing::debug!("Rejected unsupported portable SSH key container");
        VaultSshKeyError::UnsupportedKey
    })
}

fn tag(identity: Uuid, fingerprint: &str) -> Result<String, VaultSshKeyError> {
    let canonical = fingerprint.strip_prefix("SHA256:").is_some_and(|digest| {
        digest.len() == 43
            && STANDARD_NO_PAD
                .decode(digest)
                .is_ok_and(|bytes| bytes.len() == 32)
    });
    if identity.is_nil() || !canonical {
        return Err(VaultSshKeyError::InvalidBinding);
    }
    Ok(format!("portable-ssh-key:v1:{identity}:{fingerprint}"))
}

/// Wrap the original, independently encrypted OpenSSH bytes with the
/// vault's AEAD. Bind the caller's reviewed fingerprint to the stable ID.
pub fn seal_encrypted_ssh_key(
    cipher: &VaultCipher<'_>,
    identity: Uuid,
    fingerprint: &str,
    armored: &[u8],
) -> Result<EncryptedEnvelope, VaultSshKeyError> {
    let tag = tag(identity, fingerprint)?;
    if inspect_encrypted_ssh_key(armored)?.fingerprint != fingerprint {
        tracing::debug!("Rejected portable SSH key fingerprint mismatch during sealing");
        return Err(VaultSshKeyError::InvalidBinding);
    }
    cipher.encrypt_record(&tag, armored).map_err(|_| {
        tracing::warn!("Failed to seal portable SSH key envelope");
        VaultSshKeyError::Envelope
    })
}

/// Authenticate a bounded envelope and return only still-passphrase-encrypted
/// OpenSSH bytes. No passphrase is requested or stored by the codec.
pub fn open_encrypted_ssh_key(
    cipher: &VaultCipher<'_>,
    identity: Uuid,
    fingerprint: &str,
    envelope: &EncryptedEnvelope,
) -> Result<Zeroizing<Vec<u8>>, VaultSshKeyError> {
    let tag = tag(identity, fingerprint)?;
    if envelope.format_version != 1
        || envelope.suite != "aes256gcm_dek_v1"
        || envelope.key_epoch != cipher.key_epoch()
        || !envelope.salt.is_empty()
        || envelope.kdf_iterations != 0
        || envelope.argon2_m_cost.is_some()
        || envelope.argon2_t_cost.is_some()
        || envelope.argon2_p_cost.is_some()
        || envelope.nonce.len() != 16
        || envelope.ciphertext.len() > MAX_CIPHERTEXT_BASE64
    {
        tracing::debug!("Rejected unsupported portable SSH key envelope metadata");
        return Err(VaultSshKeyError::Envelope);
    }
    let armored = cipher.decrypt_record(&tag, envelope).map_err(|_| {
        tracing::debug!("Rejected unauthenticated portable SSH key envelope");
        VaultSshKeyError::Envelope
    })?;
    if inspect_encrypted_ssh_key(&armored)?.fingerprint != fingerprint {
        tracing::debug!("Rejected portable SSH key fingerprint mismatch after opening");
        return Err(VaultSshKeyError::InvalidBinding);
    }
    Ok(armored)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{VaultId, VaultKey};

    fn push_string(out: &mut Vec<u8>, bytes: &[u8]) {
        out.extend_from_slice(&(bytes.len() as u32).to_be_bytes());
        out.extend_from_slice(bytes);
    }

    fn armored(cipher: &[u8], alg: &[u8], rounds: u32, trailing: bool) -> Vec<u8> {
        let mut public = Vec::new();
        push_string(&mut public, alg);
        push_string(&mut public, &[7; 32]);
        let mut kdf = Vec::new();
        push_string(&mut kdf, &[2; 16]);
        kdf.extend_from_slice(&rounds.to_be_bytes());
        let mut wire = b"openssh-key-v1\0".to_vec();
        push_string(&mut wire, cipher);
        push_string(&mut wire, b"bcrypt");
        push_string(&mut wire, &kdf);
        wire.extend_from_slice(&1u32.to_be_bytes());
        push_string(&mut wire, &public);
        // Synthetic container for structural/AEAD boundaries, not a usable
        // private key or evidence of live OpenSSH authentication.
        push_string(&mut wire, &[3; 96]);
        if trailing {
            wire.push(0);
        }
        format!(
            "{BEGIN}\n{}\n{END}\n",
            STANDARD
                .encode(wire)
                .as_bytes()
                .chunks(70)
                .map(|line| std::str::from_utf8(line).unwrap())
                .collect::<Vec<_>>()
                .join("\n")
        )
        .into_bytes()
    }

    #[test]
    fn encrypted_software_key_gate_rejects_plaintext_hardware_and_malformed_inputs() {
        let valid = armored(b"aes256-ctr", b"ssh-ed25519", 16, false);
        assert_eq!(
            inspect_encrypted_ssh_key(&valid).unwrap().algorithm,
            "ssh-ed25519"
        );
        for bad in [
            armored(b"none", b"ssh-ed25519", 16, false),
            armored(b"aes256-ctr", b"sk-ssh-ed25519@openssh.com", 16, false),
            armored(b"aes256-ctr", b"ssh-ed25519", 15, false),
            armored(b"aes256-ctr", b"ssh-ed25519", 257, false),
            armored(b"aes256-ctr", b"ssh-ed25519", 16, true),
            valid[..valid.len() - 3].to_vec(),
            vec![0; MAX_ARMORED_KEY_BYTES + 1],
        ] {
            assert_eq!(
                inspect_encrypted_ssh_key(&bad),
                Err(VaultSshKeyError::UnsupportedKey)
            );
        }
    }

    #[test]
    fn portable_ssh_envelope_binds_vault_identity_fingerprint_and_epoch() {
        let key = VaultKey::generate().unwrap();
        let vault = VaultId::new("source").unwrap();
        let different_vault = VaultId::new("destination").unwrap();
        let cipher = VaultCipher::new(&key, &vault);
        let id = Uuid::new_v4();
        let original = armored(b"aes256-ctr", b"ssh-ed25519", 16, false);
        let info = inspect_encrypted_ssh_key(&original).unwrap();
        let fingerprint = info.fingerprint.as_str();
        let envelope = seal_encrypted_ssh_key(&cipher, id, fingerprint, &original).unwrap();
        assert_eq!(
            &*open_encrypted_ssh_key(&cipher, id, fingerprint, &envelope).unwrap(),
            &original
        );
        let wrong_fingerprint = compute_sha256_fingerprint(b"another key");
        assert!(seal_encrypted_ssh_key(&cipher, id, &wrong_fingerprint, &original).is_err());
        assert!(seal_encrypted_ssh_key(&cipher, Uuid::nil(), fingerprint, &original).is_err());
        assert!(open_encrypted_ssh_key(&cipher, Uuid::new_v4(), fingerprint, &envelope).is_err());
        assert!(open_encrypted_ssh_key(&cipher, id, &wrong_fingerprint, &envelope).is_err());
        assert!(open_encrypted_ssh_key(
            &VaultCipher::new(&key, &different_vault),
            id,
            fingerprint,
            &envelope
        )
        .is_err());
        assert!(open_encrypted_ssh_key(
            &VaultCipher::new(&key, &vault).with_key_epoch(2),
            id,
            fingerprint,
            &envelope
        )
        .is_err());
        let mut tampered = envelope;
        tampered.ciphertext.replace_range(0..4, "!!!!");
        assert!(open_encrypted_ssh_key(&cipher, id, fingerprint, &tampered).is_err());
    }
}
