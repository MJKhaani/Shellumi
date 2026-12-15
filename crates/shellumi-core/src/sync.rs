//! End-to-end encrypted synchronization models and cryptographic envelope.
//!
//! Provides zero-knowledge AEAD envelope encryption (AES-256-GCM via `ring`),
//! PBKDF2-HMAC-SHA256 key derivation with high iteration counts, bound associated
//! data to prevent ciphertext transposition, sync conflict detection, and OAuth 2.0
//! PKCE challenge helpers for Google Drive synchronization.

mod cloud;
pub mod drive_groups;
mod http_transport;
pub mod revisions;
pub use cloud::{execute_snapshot_sync, CloudConflictResolution};
#[cfg(test)]
use http_transport::curl_private_config;
pub use http_transport::{parse_raw_http_response, SystemHttpTransport};
pub use revisions::{CloudState, RevisionHistory};

use base64::engine::general_purpose::{STANDARD as BASE64_STANDARD, URL_SAFE_NO_PAD};
use base64::Engine;
use ring::aead::{
    Aad, BoundKey, Nonce, NonceSequence, OpeningKey, SealingKey, UnboundKey, AES_256_GCM, NONCE_LEN,
};
use ring::digest::{digest, SHA256};
use ring::pbkdf2;
use ring::rand::{SecureRandom, SystemRandom};
use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};
use std::fmt;
use std::num::NonZeroU32;
use zeroize::Zeroizing;

/// Standard PBKDF2 iterations for vault key derivation.
pub const DEFAULT_KDF_ITERATIONS: u32 = 600_000;
/// Minimum required passphrase length.
pub const MIN_PASSPHRASE_LENGTH: usize = 8;
/// Salt length in bytes.
pub const SALT_LEN: usize = 16;
/// AEAD Key length in bytes for AES-256-GCM.
pub const KEY_LEN: usize = 32;

#[derive(Debug, PartialEq, Eq)]
pub enum SyncError {
    PassphraseTooShort(usize),
    EmptyPassphrase,
    RandomGenerationFailed,
    KeyDerivationFailed,
    EncryptionFailed,
    DecryptionFailed,
    InvalidBase64(String),
    InvalidSaltLength,
    InvalidNonceLength,
    Serialization(String),
    Deserialization(String),
    InvalidRecord(String),
    StateMismatch,
    MissingAuthCode,
    InvalidHttpCallback(String),
    Network(String),
    Http(u16, String),
    Api(String),
    PasswordMissingUppercase,
    PasswordMissingLowercase,
    PasswordMissingDigit,
    PasswordMissingSymbol,
    PasswordMismatch,
    UnsupportedEnvelopeFormat(u32),
    CorruptedEnvelope(String),
    Io(String),
}

impl From<std::io::Error> for SyncError {
    fn from(err: std::io::Error) -> Self {
        Self::Io(err.to_string())
    }
}

impl fmt::Display for SyncError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::PassphraseTooShort(len) => {
                write!(
                    f,
                    "passphrase too short ({len} chars); minimum is {MIN_PASSPHRASE_LENGTH}"
                )
            }
            Self::EmptyPassphrase => f.write_str("passphrase cannot be empty"),
            Self::RandomGenerationFailed => f.write_str("cryptographic RNG failure"),
            Self::KeyDerivationFailed => f.write_str("key derivation failed"),
            Self::EncryptionFailed => f.write_str("authenticated encryption failed"),
            Self::DecryptionFailed => {
                f.write_str("decryption failed: incorrect passphrase or corrupted data")
            }
            Self::InvalidBase64(msg) => write!(f, "invalid base64 encoding: {msg}"),
            Self::InvalidSaltLength => write!(f, "salt must be exactly {SALT_LEN} bytes"),
            Self::InvalidNonceLength => write!(f, "nonce must be exactly {NONCE_LEN} bytes"),
            Self::Serialization(msg) => write!(f, "serialization error: {msg}"),
            Self::Deserialization(msg) => write!(f, "deserialization error: {msg}"),
            Self::InvalidRecord(msg) => write!(f, "invalid sync record: {msg}"),
            Self::StateMismatch => {
                f.write_str("OAuth CSRF state mismatch: potential forgery attempt")
            }
            Self::MissingAuthCode => {
                f.write_str("OAuth redirect did not include an authorization code")
            }
            Self::InvalidHttpCallback(msg) => write!(f, "invalid HTTP callback request: {msg}"),
            Self::Network(msg) => write!(f, "network error: {msg}"),
            Self::Http(code, msg) => write!(f, "HTTP error {code}: {msg}"),
            Self::Api(msg) => write!(f, "Google Drive API error: {msg}"),
            Self::PasswordMissingUppercase => {
                f.write_str("password must contain at least one uppercase letter")
            }
            Self::PasswordMissingLowercase => {
                f.write_str("password must contain at least one lowercase letter")
            }
            Self::PasswordMissingDigit => f.write_str("password must contain at least one number"),
            Self::PasswordMissingSymbol => {
                f.write_str("password must contain at least one symbol or special character")
            }
            Self::PasswordMismatch => f.write_str("passwords do not match"),
            Self::UnsupportedEnvelopeFormat(v) => {
                write!(f, "unsupported envelope format version {v}")
            }
            Self::CorruptedEnvelope(msg) => write!(f, "corrupted key envelope: {msg}"),
            Self::Io(msg) => write!(f, "I/O error: {msg}"),
        }
    }
}

impl std::error::Error for SyncError {}

/// One-time nonce sequence for `ring::aead`.
struct OneNonce(Option<Nonce>);

impl NonceSequence for OneNonce {
    fn advance(&mut self) -> Result<Nonce, ring::error::Unspecified> {
        self.0.take().ok_or(ring::error::Unspecified)
    }
}

fn default_format_version() -> u32 {
    1
}

fn default_suite() -> String {
    "aes256gcm_dek_v1".to_string()
}

/// Standard Argon2id memory cost in KiB (64 MiB).
pub const DEFAULT_ARGON2_M_COST: u32 = 64 * 1024;
/// Standard Argon2id time cost (iterations).
pub const DEFAULT_ARGON2_T_COST: u32 = 3;
/// Standard Argon2id parallelism.
pub const DEFAULT_ARGON2_P_COST: u32 = 1;

/// An authenticated ciphertext envelope containing encrypted data and metadata.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct EncryptedEnvelope {
    /// Envelope format version (default: 1, v2 for Argon2id envelopes).
    #[serde(default = "default_format_version")]
    pub format_version: u32,
    /// Cipher suite identifier (e.g. `aes256gcm_dek_v1`, `argon2id_aes256gcm_legacy`, `argon2id_aes256gcm_v2`).
    #[serde(default = "default_suite")]
    pub suite: String,
    /// Active key epoch for the vault.
    #[serde(default)]
    pub key_epoch: u32,
    /// Base64-encoded KDF salt (16 bytes, empty for direct-DEK envelopes).
    #[serde(default)]
    pub salt: String,
    /// Base64-encoded AEAD nonce (12 bytes).
    pub nonce: String,
    /// Base64-encoded ciphertext + 16-byte Poly1305/GCM authentication tag.
    pub ciphertext: String,
    /// Bound associated data (e.g. `entity_type:object_id`).
    #[serde(default)]
    pub associated_data: String,
    /// KDF iteration count (0 for direct-DEK envelopes, PBKDF2 iterations for legacy v1).
    #[serde(default)]
    pub kdf_iterations: u32,
    /// Argon2id memory cost in KiB.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub argon2_m_cost: Option<u32>,
    /// Argon2id time cost (passes).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub argon2_t_cost: Option<u32>,
    /// Argon2id degree of parallelism.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub argon2_p_cost: Option<u32>,
}

impl Default for EncryptedEnvelope {
    fn default() -> Self {
        Self {
            format_version: default_format_version(),
            suite: default_suite(),
            key_epoch: 1,
            salt: String::new(),
            nonce: String::new(),
            ciphertext: String::new(),
            associated_data: String::new(),
            kdf_iterations: 0,
            argon2_m_cost: None,
            argon2_t_cost: None,
            argon2_p_cost: None,
        }
    }
}

/// Validates user-defined vault password strength.
///
/// Requires minimum 8 characters with at least one uppercase letter, one lowercase letter,
/// one number, and one symbol or punctuation character.
pub fn validate_vault_password(password: &str) -> Result<(), SyncError> {
    if password.is_empty() {
        return Err(SyncError::EmptyPassphrase);
    }
    if password.chars().count() < MIN_PASSPHRASE_LENGTH {
        return Err(SyncError::PassphraseTooShort(password.chars().count()));
    }
    // High-entropy recovery codes (e.g. 32+ characters with hyphen block delimiters)
    if password.chars().count() >= 32
        && password.chars().filter(|c| *c == '-').count() >= 3
        && password.chars().any(|c| c.is_ascii_alphanumeric())
    {
        return Ok(());
    }

    if !password.chars().any(|c| c.is_ascii_uppercase()) {
        return Err(SyncError::PasswordMissingUppercase);
    }
    if !password.chars().any(|c| c.is_ascii_lowercase()) {
        return Err(SyncError::PasswordMissingLowercase);
    }
    if !password.chars().any(|c| c.is_ascii_digit()) {
        return Err(SyncError::PasswordMissingDigit);
    }
    if !password
        .chars()
        .any(|c| c.is_ascii_punctuation() || (!c.is_alphanumeric() && !c.is_whitespace()))
    {
        return Err(SyncError::PasswordMissingSymbol);
    }
    Ok(())
}

/// Derives a 256-bit Key Encryption Key (KEK) using Argon2id with memory zeroization on drop.
pub fn derive_argon2id_key(
    password: &str,
    salt: &[u8],
    m_cost: u32,
    t_cost: u32,
    p_cost: u32,
) -> Result<Zeroizing<[u8; KEY_LEN]>, SyncError> {
    if password.is_empty() {
        return Err(SyncError::EmptyPassphrase);
    }
    if salt.len() < SALT_LEN {
        return Err(SyncError::InvalidSaltLength);
    }
    let params = argon2::Params::new(m_cost, t_cost, p_cost, Some(KEY_LEN))
        .map_err(|_| SyncError::KeyDerivationFailed)?;
    let argon2_inst =
        argon2::Argon2::new(argon2::Algorithm::Argon2id, argon2::Version::V0x13, params);
    let mut key = Zeroizing::new([0u8; KEY_LEN]);
    argon2_inst
        .hash_password_into(password.as_bytes(), salt, key.as_mut())
        .map_err(|_| SyncError::KeyDerivationFailed)?;
    Ok(key)
}

/// Derives a 256-bit Key Encryption Key (KEK) using PBKDF2-HMAC-SHA256 with memory zeroization on drop.
pub fn derive_key(
    passphrase: &str,
    salt: &[u8],
    iterations: u32,
) -> Result<Zeroizing<[u8; KEY_LEN]>, SyncError> {
    if passphrase.is_empty() {
        return Err(SyncError::EmptyPassphrase);
    }
    if passphrase.len() < MIN_PASSPHRASE_LENGTH {
        return Err(SyncError::PassphraseTooShort(passphrase.len()));
    }
    if salt.len() != SALT_LEN {
        return Err(SyncError::InvalidSaltLength);
    }
    let iter = NonZeroU32::new(iterations).ok_or(SyncError::KeyDerivationFailed)?;
    let mut key = Zeroizing::new([0u8; KEY_LEN]);
    pbkdf2::derive(
        pbkdf2::PBKDF2_HMAC_SHA256,
        iter,
        salt,
        passphrase.as_bytes(),
        key.as_mut(),
    );
    Ok(key)
}

/// Generates a 16-byte cryptographically secure random salt.
pub fn generate_salt() -> Result<[u8; SALT_LEN], SyncError> {
    let rng = SystemRandom::new();
    let mut salt = [0u8; SALT_LEN];
    rng.fill(&mut salt)
        .map_err(|_| SyncError::RandomGenerationFailed)?;
    Ok(salt)
}

/// Generates a 12-byte cryptographically secure random nonce.
pub fn generate_nonce() -> Result<[u8; NONCE_LEN], SyncError> {
    let rng = SystemRandom::new();
    let mut nonce = [0u8; NONCE_LEN];
    rng.fill(&mut nonce)
        .map_err(|_| SyncError::RandomGenerationFailed)?;
    Ok(nonce)
}

/// Encrypts plaintext bytes using AES-256-GCM authenticated encryption.
pub fn seal_payload(
    key: &[u8; KEY_LEN],
    nonce_bytes: &[u8; NONCE_LEN],
    plaintext: &[u8],
    associated_data: &[u8],
) -> Result<Vec<u8>, SyncError> {
    let unbound_key =
        UnboundKey::new(&AES_256_GCM, key).map_err(|_| SyncError::EncryptionFailed)?;
    let nonce =
        Nonce::try_assume_unique_for_key(nonce_bytes).map_err(|_| SyncError::EncryptionFailed)?;
    let mut sealing_key = SealingKey::new(unbound_key, OneNonce(Some(nonce)));

    let mut in_out = plaintext.to_vec();
    sealing_key
        .seal_in_place_append_tag(Aad::from(associated_data), &mut in_out)
        .map_err(|_| SyncError::EncryptionFailed)?;
    Ok(in_out)
}

/// Decrypts ciphertext and verifies the authentication tag using AES-256-GCM.
pub fn open_payload(
    key: &[u8; KEY_LEN],
    nonce_bytes: &[u8; NONCE_LEN],
    ciphertext_and_tag: &[u8],
    associated_data: &[u8],
) -> Result<Vec<u8>, SyncError> {
    let unbound_key =
        UnboundKey::new(&AES_256_GCM, key).map_err(|_| SyncError::DecryptionFailed)?;
    let nonce =
        Nonce::try_assume_unique_for_key(nonce_bytes).map_err(|_| SyncError::DecryptionFailed)?;
    let mut opening_key = OpeningKey::new(unbound_key, OneNonce(Some(nonce)));

    let mut in_out = ciphertext_and_tag.to_vec();
    let decrypted = opening_key
        .open_in_place(Aad::from(associated_data), &mut in_out)
        .map_err(|_| SyncError::DecryptionFailed)?;
    Ok(decrypted.to_vec())
}

/// Encrypts any serializable entity into a self-contained `EncryptedEnvelope` using default KDF iterations.
pub fn encrypt_entity<T: Serialize>(
    passphrase: &str,
    entity_type: &str,
    object_id: &str,
    data: &T,
) -> Result<EncryptedEnvelope, SyncError> {
    encrypt_entity_with_iterations(
        passphrase,
        entity_type,
        object_id,
        data,
        DEFAULT_KDF_ITERATIONS,
    )
}

/// Encrypts any serializable entity into a self-contained `EncryptedEnvelope` with custom KDF iterations.
pub fn encrypt_entity_with_iterations<T: Serialize>(
    passphrase: &str,
    entity_type: &str,
    object_id: &str,
    data: &T,
    iterations: u32,
) -> Result<EncryptedEnvelope, SyncError> {
    let json_bytes =
        serde_json::to_vec(data).map_err(|e| SyncError::Serialization(e.to_string()))?;
    let salt = generate_salt()?;
    let nonce = generate_nonce()?;
    let key = derive_key(passphrase, &salt, iterations)?;

    let aad_string = format!("{entity_type}:{object_id}");
    let ciphertext = seal_payload(&key, &nonce, &json_bytes, aad_string.as_bytes())?;

    Ok(EncryptedEnvelope {
        format_version: 1,
        suite: "argon2id_aes256gcm_legacy".to_string(),
        key_epoch: 0,
        salt: BASE64_STANDARD.encode(salt),
        nonce: BASE64_STANDARD.encode(nonce),
        ciphertext: BASE64_STANDARD.encode(ciphertext),
        associated_data: aad_string,
        kdf_iterations: iterations,
        argon2_m_cost: None,
        argon2_t_cost: None,
        argon2_p_cost: None,
    })
}

/// Decrypts an `EncryptedEnvelope` back into the target entity type.
pub fn decrypt_entity<T: DeserializeOwned>(
    passphrase: &str,
    envelope: &EncryptedEnvelope,
) -> Result<T, SyncError> {
    let nonce_bytes = BASE64_STANDARD
        .decode(&envelope.nonce)
        .map_err(|e| SyncError::InvalidBase64(e.to_string()))?;
    let ciphertext_and_tag = BASE64_STANDARD
        .decode(&envelope.ciphertext)
        .map_err(|e| SyncError::InvalidBase64(e.to_string()))?;

    if nonce_bytes.len() != NONCE_LEN {
        return Err(SyncError::InvalidNonceLength);
    }

    let mut nonce_arr = [0u8; NONCE_LEN];
    nonce_arr.copy_from_slice(&nonce_bytes);

    let key: Zeroizing<[u8; KEY_LEN]> = if envelope.salt.is_empty() && envelope.kdf_iterations == 0
    {
        if let Ok(dek_bytes) = BASE64_STANDARD.decode(passphrase) {
            if dek_bytes.len() == KEY_LEN {
                let mut arr = [0u8; KEY_LEN];
                arr.copy_from_slice(&dek_bytes);
                Zeroizing::new(arr)
            } else {
                let d = digest(&SHA256, passphrase.as_bytes());
                let mut arr = [0u8; KEY_LEN];
                arr.copy_from_slice(d.as_ref());
                Zeroizing::new(arr)
            }
        } else if passphrase.len() == KEY_LEN {
            let mut arr = [0u8; KEY_LEN];
            arr.copy_from_slice(passphrase.as_bytes());
            Zeroizing::new(arr)
        } else {
            let d = digest(&SHA256, passphrase.as_bytes());
            let mut arr = [0u8; KEY_LEN];
            arr.copy_from_slice(d.as_ref());
            Zeroizing::new(arr)
        }
    } else {
        let salt = BASE64_STANDARD
            .decode(&envelope.salt)
            .map_err(|e| SyncError::InvalidBase64(e.to_string()))?;
        if salt.len() != SALT_LEN {
            return Err(SyncError::InvalidSaltLength);
        }
        let mut salt_arr = [0u8; SALT_LEN];
        salt_arr.copy_from_slice(&salt);
        derive_key(passphrase, &salt_arr, envelope.kdf_iterations)?
    };

    let plaintext = open_payload(
        &key,
        &nonce_arr,
        &ciphertext_and_tag,
        envelope.associated_data.as_bytes(),
    )?;

    serde_json::from_slice(&plaintext).map_err(|e| SyncError::Deserialization(e.to_string()))
}

/// Entity types supported by the synchronization engine.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SyncEntityType {
    Host,
    Group,
    Tunnel,
    Snippet,
    SnippetPackage,
    Workspace,
    SharedVault,
    TeamMember,
    AuditRecord,
    CloudProvider,
    Identity,
}

impl fmt::Display for SyncEntityType {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Host => f.write_str("host"),
            Self::Group => f.write_str("group"),
            Self::Tunnel => f.write_str("tunnel"),
            Self::Snippet => f.write_str("snippet"),
            Self::SnippetPackage => f.write_str("snippet_package"),
            Self::Workspace => f.write_str("workspace"),
            Self::SharedVault => f.write_str("shared_vault"),
            Self::TeamMember => f.write_str("team_member"),
            Self::AuditRecord => f.write_str("audit_record"),
            Self::CloudProvider => f.write_str("cloud_provider"),
            Self::Identity => f.write_str("identity"),
        }
    }
}

/// A versioned synchronization record containing either an encrypted envelope or a deletion tombstone.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SyncRecord {
    pub object_id: String,
    pub entity_type: SyncEntityType,
    pub version: u64,
    pub device_id: String,
    pub updated_at: u64,
    pub deleted: bool,
    pub envelope: Option<EncryptedEnvelope>,
}

impl SyncRecord {
    /// Creates a new active sync record.
    pub fn new(
        object_id: impl Into<String>,
        entity_type: SyncEntityType,
        version: u64,
        device_id: impl Into<String>,
        updated_at: u64,
        envelope: EncryptedEnvelope,
    ) -> Self {
        Self {
            object_id: object_id.into(),
            entity_type,
            version,
            device_id: device_id.into(),
            updated_at,
            deleted: false,
            envelope: Some(envelope),
        }
    }

    /// Creates a deletion tombstone record.
    pub fn tombstone(
        object_id: impl Into<String>,
        entity_type: SyncEntityType,
        version: u64,
        device_id: impl Into<String>,
        updated_at: u64,
    ) -> Self {
        Self {
            object_id: object_id.into(),
            entity_type,
            version,
            device_id: device_id.into(),
            updated_at,
            deleted: true,
            envelope: None,
        }
    }
}

/// Recommended action when comparing a local record with an incoming remote record.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SyncAction {
    /// Remote record is newer; apply it locally.
    ApplyRemote,
    /// Local record is newer; upload it to remote.
    UploadLocal,
    /// Records are identical and already synchronized.
    InSync,
    /// Concurrent conflict detected (same version, different origin devices).
    Conflict,
}

/// Resolves synchronization action by comparing versions, update timestamps, and device origins.
pub fn determine_sync_action(local: Option<&SyncRecord>, remote: &SyncRecord) -> SyncAction {
    let Some(local) = local else {
        return SyncAction::ApplyRemote;
    };

    if remote.version > local.version {
        SyncAction::ApplyRemote
    } else if local.version > remote.version {
        SyncAction::UploadLocal
    } else {
        // Versions are identical
        if local.deleted == remote.deleted
            && local.updated_at == remote.updated_at
            && local.device_id == remote.device_id
        {
            SyncAction::InSync
        } else if local.device_id != remote.device_id {
            SyncAction::Conflict
        } else if remote.updated_at > local.updated_at {
            SyncAction::ApplyRemote
        } else if local.updated_at > remote.updated_at {
            SyncAction::UploadLocal
        } else {
            SyncAction::InSync
        }
    }
}

/// Complete encrypted vault snapshot for export, import, or cloud storage.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SyncVault {
    pub vault_id: String,
    pub schema_version: u32,
    pub created_at: u64,
    pub updated_at: u64,
    pub records: Vec<SyncRecord>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub encrypted_directory: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub key_envelope: Option<EncryptedEnvelope>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cloud_state: Option<CloudState>,
    /// Separate from the live Drive sync formats; included in the publication MAC.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub staged_credential_inventory: Option<EncryptedEnvelope>,
}

/// Authenticated password-bearing records. Clients that know only v1/v2
/// reject this schema rather than overwriting credentials they cannot read.
pub const VAULT_PASSWORD_SNAPSHOT_SCHEMA: u32 = 4;
/// v5 adds optional vault-encrypted software SSH key envelopes. Older clients
/// must decline these publications rather than treating them as metadata only.
pub const VAULT_SSH_KEY_SNAPSHOT_SCHEMA: u32 = 5;

pub fn drive_schema_has_credentials(schema: u32) -> bool {
    matches!(
        schema,
        VAULT_PASSWORD_SNAPSHOT_SCHEMA | VAULT_SSH_KEY_SNAPSHOT_SCHEMA
    )
}

impl SyncVault {
    pub fn new(vault_id: impl Into<String>, created_at: u64) -> Self {
        Self {
            vault_id: vault_id.into(),
            schema_version: 1,
            created_at,
            updated_at: created_at,
            records: Vec::new(),
            encrypted_directory: None,
            key_envelope: None,
            cloud_state: None,
            staged_credential_inventory: None,
        }
    }

    /// Refuse an unknown record schema before publishing or importing a snapshot.
    pub fn validate_snapshot_version(&self) -> Result<(), SyncError> {
        if (!matches!(self.schema_version, 1 | 2)
            && !drive_schema_has_credentials(self.schema_version))
            || self.staged_credential_inventory.is_some()
            || (drive_schema_has_credentials(self.schema_version) && self.cloud_state.is_none())
        {
            return Err(revisions::protocol_error(
                "Unsupported vault snapshot schema. Update Shellumi before synchronizing this vault.",
            ));
        }
        Ok(())
    }

    /// Serializes the vault to pretty-printed JSON.
    pub fn to_json(&self) -> Result<String, SyncError> {
        serde_json::to_string_pretty(self).map_err(|e| SyncError::Serialization(e.to_string()))
    }

    /// Deserializes a vault from JSON.
    pub fn from_json(json: &str) -> Result<Self, SyncError> {
        serde_json::from_str(json).map_err(|e| SyncError::Deserialization(e.to_string()))
    }
}

/// OAuth 2.0 PKCE (Proof Key for Code Exchange, RFC 7636) code verifier and challenge.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PkceChallenge {
    pub code_verifier: String,
    pub code_challenge: String,
}

/// Generates an RFC 7636 compliant PKCE challenge using 32 random bytes and SHA-256.
pub fn generate_pkce_challenge() -> Result<PkceChallenge, SyncError> {
    let rng = SystemRandom::new();
    let mut random_bytes = [0u8; 32];
    rng.fill(&mut random_bytes)
        .map_err(|_| SyncError::RandomGenerationFailed)?;

    let code_verifier = URL_SAFE_NO_PAD.encode(random_bytes);
    let digest_output = digest(&SHA256, code_verifier.as_bytes());
    let code_challenge = URL_SAFE_NO_PAD.encode(digest_output.as_ref());

    Ok(PkceChallenge {
        code_verifier,
        code_challenge,
    })
}

/// Builds an authorization URL for the Google Drive `appDataFolder` scope with PKCE.
pub fn build_google_drive_auth_url(
    client_id: &str,
    redirect_uri: &str,
    pkce: &PkceChallenge,
    state: &str,
) -> String {
    let scope = url_encode("https://www.googleapis.com/auth/drive.appdata");
    format!(
        "https://accounts.google.com/o/oauth2/v2/auth?\
        client_id={}&\
        redirect_uri={}&\
        response_type=code&\
        scope={scope}&\
        code_challenge={}&\
        code_challenge_method=S256&\
        state={}&\
        access_type=offline&\
        prompt=consent",
        url_encode(client_id),
        url_encode(redirect_uri),
        url_encode(&pkce.code_challenge),
        url_encode(state),
    )
}

/// Parses an incoming OAuth HTTP GET callback request line, validates CSRF state, and extracts the auth code.
pub fn parse_oauth_callback_request(
    request_line: &str,
    expected_state: &str,
) -> Result<String, SyncError> {
    let parts: Vec<&str> = request_line.split_whitespace().collect();
    if parts.len() < 2 || parts[0] != "GET" {
        return Err(SyncError::InvalidHttpCallback(
            "expected HTTP GET request".into(),
        ));
    }

    let uri = parts[1];
    let query_str = uri
        .split_once('?')
        .map(|(_, q)| q)
        .ok_or_else(|| SyncError::InvalidHttpCallback("missing query string".into()))?;

    let mut code = None;
    let mut state = None;
    let mut error = None;

    for pair in query_str.split('&') {
        if let Some((k, v)) = pair.split_once('=') {
            match k {
                "code" => code = Some(v.to_string()),
                "state" => state = Some(v.to_string()),
                "error" => error = Some(v.to_string()),
                _ => {}
            }
        }
    }

    if let Some(err) = error {
        return Err(SyncError::InvalidHttpCallback(format!(
            "OAuth error: {err}"
        )));
    }

    let Some(state) = state else {
        return Err(SyncError::StateMismatch);
    };

    if state != expected_state {
        return Err(SyncError::StateMismatch);
    }

    code.ok_or(SyncError::MissingAuthCode)
}

/// Constructs an HTTP/1.1 response for the browser upon OAuth redirection.
pub fn build_oauth_callback_response(is_success: bool, error_msg: Option<&str>) -> String {
    let (status, title, body) = if is_success {
        (
            "200 OK",
            "Authentication Successful",
            "<h1>Authentication Successful</h1><p>You may close this tab and return to Shellumi.</p>".to_string(),
        )
    } else {
        (
            "400 Bad Request",
            "Authentication Failed",
            format!(
                "<h1>Authentication Failed</h1><p>{}</p>",
                error_msg.unwrap_or("Unknown error occurred.")
            ),
        )
    };

    let html = format!(
        "<!DOCTYPE html><html><head><title>{title}</title><style>body {{ font-family: -apple-system, BlinkMacSystemFont, 'Segoe UI', Roboto, sans-serif; background: #0f172a; color: #f8fafc; display: flex; align-items: center; justify-content: center; height: 100vh; margin: 0; }} .card {{ background: #1e293b; padding: 2rem; border-radius: 0.5rem; text-align: center; max-width: 400px; }} h1 {{ font-size: 1.25rem; margin-bottom: 0.5rem; color: #38bdf8; }} p {{ font-size: 0.875rem; color: #94a3b8; }}</style></head><body><div class=\"card\">{body}</div></body></html>"
    );

    format!(
        "HTTP/1.1 {status}\r\nContent-Type: text/html; charset=utf-8\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{html}",
        html.len()
    )
}

/// Ephemeral loopback HTTP listener for OAuth 2.0 authorization callbacks.
pub struct OAuthCallbackListener {
    listener: std::net::TcpListener,
    port: u16,
}

impl OAuthCallbackListener {
    /// Binds to an ephemeral loopback port (`127.0.0.1:0`).
    pub fn bind_ephemeral() -> Result<Self, SyncError> {
        let listener = std::net::TcpListener::bind("127.0.0.1:0")
            .map_err(|e| SyncError::Network(e.to_string()))?;
        let port = listener
            .local_addr()
            .map_err(|e| SyncError::Network(e.to_string()))?
            .port();
        Ok(Self { listener, port })
    }

    /// Returns the port bound on loopback.
    pub fn port(&self) -> u16 {
        self.port
    }

    /// Returns the complete redirect URI registered with the OAuth provider.
    pub fn redirect_uri(&self) -> String {
        format!("http://127.0.0.1:{}/callback", self.port)
    }

    /// Blocks until an incoming redirect arrives or the timeout expires, then parses the auth code.
    pub fn wait_for_code(
        self,
        expected_state: &str,
        timeout: std::time::Duration,
    ) -> Result<String, SyncError> {
        let never = std::sync::atomic::AtomicBool::new(false);
        self.wait_for_code_cancellable(expected_state, timeout, &never)
    }

    /// Waits for an incoming OAuth redirect while supporting cancellation and ignoring `/favicon.ico`.
    pub fn wait_for_code_cancellable(
        self,
        expected_state: &str,
        timeout: std::time::Duration,
        cancelled: &std::sync::atomic::AtomicBool,
    ) -> Result<String, SyncError> {
        use std::io::{Read, Write};
        use std::sync::atomic::Ordering;

        self.listener
            .set_nonblocking(true)
            .map_err(|e| SyncError::Network(e.to_string()))?;
        let deadline = std::time::Instant::now() + timeout;

        loop {
            if cancelled.load(Ordering::Acquire) {
                return Err(SyncError::Api("Google sign-in was cancelled.".into()));
            }
            if std::time::Instant::now() >= deadline {
                return Err(SyncError::Network(
                    "Timed out waiting for Google sign-in callback.".into(),
                ));
            }
            match self.listener.accept() {
                Ok((mut stream, _)) => {
                    let _ = stream.set_nonblocking(false);
                    let remaining = deadline.saturating_duration_since(std::time::Instant::now());
                    let _ = stream
                        .set_read_timeout(Some(remaining.min(std::time::Duration::from_secs(5))));

                    let mut buf = [0u8; 8192];
                    let n = match stream.read(&mut buf) {
                        Ok(n) => n,
                        Err(_) => continue,
                    };
                    if n == 0 {
                        continue;
                    }
                    let request = String::from_utf8_lossy(&buf[..n]);
                    let first_line = request.lines().next().unwrap_or_default();

                    // Ignore browser automatic favicon requests without aborting the attempt.
                    if first_line.starts_with("GET /favicon.ico") {
                        let _ = stream.write_all(
                            b"HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
                        );
                        let _ = stream.flush();
                        continue;
                    }

                    let result = parse_oauth_callback_request(first_line, expected_state);
                    let response = match &result {
                        Ok(_) => build_oauth_callback_response(true, None),
                        Err(e) => build_oauth_callback_response(false, Some(&e.to_string())),
                    };

                    let _ = stream.write_all(response.as_bytes());
                    let _ = stream.flush();

                    return result;
                }
                Err(ref e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                    std::thread::sleep(std::time::Duration::from_millis(40));
                }
                Err(e) => return Err(SyncError::Network(e.to_string())),
            }
        }
    }
}

/// Token bundle containing OAuth 2.0 access and refresh tokens.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OAuthTokenBundle {
    pub access_token: String,
    pub refresh_token: Option<String>,
    pub token_type: String,
    pub expires_in: Option<u64>,
    pub scope: Option<String>,
    pub acquired_at: u64,
    #[serde(default)]
    pub client_id: Option<String>,
}

impl fmt::Debug for OAuthTokenBundle {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("OAuthTokenBundle")
            .field("expires_in", &self.expires_in)
            .field("acquired_at", &self.acquired_at)
            .field("has_refresh_token", &self.refresh_token.is_some())
            .finish_non_exhaustive()
    }
}

impl OAuthTokenBundle {
    pub fn new(
        access_token: impl Into<String>,
        refresh_token: Option<String>,
        expires_in: Option<u64>,
        scope: Option<String>,
        acquired_at: u64,
    ) -> Self {
        Self {
            access_token: access_token.into(),
            refresh_token,
            token_type: "Bearer".to_string(),
            expires_in,
            scope,
            acquired_at,
            client_id: None,
        }
    }

    /// Attaches an OAuth client ID to this token bundle.
    pub fn with_client_id(mut self, client_id: impl Into<String>) -> Self {
        self.client_id = Some(client_id.into());
        self
    }

    /// Checks if the token is expired given a unix timestamp in seconds, with a 60-second grace window.
    pub fn is_expired(&self, current_time: u64) -> bool {
        if let Some(exp) = self.expires_in {
            current_time >= self.acquired_at.saturating_add(exp).saturating_sub(60)
        } else {
            false
        }
    }

    /// Persists this token bundle into the provided secure credential store.
    pub fn save_to_store(
        &self,
        store: &dyn crate::credential::CredentialStore,
    ) -> Result<(), SyncError> {
        let json =
            serde_json::to_string(self).map_err(|e| SyncError::Serialization(e.to_string()))?;
        store
            .set_secret(OAUTH_TOKEN_SERVICE, OAUTH_TOKEN_ACCOUNT, &json)
            .map_err(|e| SyncError::Api(format!("failed to store OAuth token: {e}")))?;
        if let Some(ref cid) = self.client_id {
            let _ = Self::save_client_id(store, cid);
        }
        Ok(())
    }

    /// Loads a persisted token bundle from the provided secure credential store.
    pub fn load_from_store(
        store: &dyn crate::credential::CredentialStore,
    ) -> Result<Option<Self>, SyncError> {
        match store.get_secret(OAUTH_TOKEN_SERVICE, OAUTH_TOKEN_ACCOUNT) {
            Ok(Some(secret)) => {
                let bundle: Self = serde_json::from_str(secret.expose_secret()).map_err(|e| {
                    SyncError::Deserialization(format!("corrupted OAuth token: {e}"))
                })?;
                Ok(Some(bundle))
            }
            Ok(None) => Ok(None),
            Err(e) => Err(SyncError::Api(format!("failed to load OAuth token: {e}"))),
        }
    }

    /// Persists the active Google OAuth client ID into the credential store.
    pub fn save_client_id(
        store: &dyn crate::credential::CredentialStore,
        client_id: &str,
    ) -> Result<(), SyncError> {
        let trimmed = client_id.trim();
        if trimmed.is_empty() {
            return Err(SyncError::Api("OAuth client ID cannot be empty".into()));
        }
        store
            .set_secret(OAUTH_TOKEN_SERVICE, OAUTH_CLIENT_ID_ACCOUNT, trimmed)
            .map_err(|e| SyncError::Api(format!("failed to store OAuth client ID: {e}")))?;
        Ok(())
    }

    /// Loads the persisted Google OAuth client ID from the credential store.
    pub fn load_client_id(
        store: &dyn crate::credential::CredentialStore,
    ) -> Result<Option<String>, SyncError> {
        match store.get_secret(OAUTH_TOKEN_SERVICE, OAUTH_CLIENT_ID_ACCOUNT) {
            Ok(Some(s)) => {
                let val = s.expose_secret().trim().to_string();
                if !val.is_empty() {
                    return Ok(Some(val));
                }
            }
            Ok(None) => {}
            Err(e) => {
                return Err(SyncError::Api(format!(
                    "failed to load OAuth client ID: {e}"
                )))
            }
        }

        // Fallback: check token bundle if client_id is embedded
        if let Ok(Some(secret)) = store.get_secret(OAUTH_TOKEN_SERVICE, OAUTH_TOKEN_ACCOUNT) {
            if let Ok(bundle) = serde_json::from_str::<Self>(secret.expose_secret()) {
                if let Some(cid) = bundle.client_id {
                    let trimmed = cid.trim().to_string();
                    if !trimmed.is_empty() {
                        return Ok(Some(trimmed));
                    }
                }
            }
        }

        // Optional environment variable fallback
        if let Ok(env_cid) = std::env::var("SHELLUMI_GOOGLE_CLIENT_ID") {
            let trimmed = env_cid.trim().to_string();
            if !trimmed.is_empty() {
                return Ok(Some(trimmed));
            }
        }

        Ok(None)
    }

    /// Deletes the persisted token bundle from the provided secure credential store.
    pub fn delete_from_store(
        store: &dyn crate::credential::CredentialStore,
    ) -> Result<bool, SyncError> {
        let _ = store.delete_secret(OAUTH_TOKEN_SERVICE, OAUTH_CLIENT_ID_ACCOUNT);
        store
            .delete_secret(OAUTH_TOKEN_SERVICE, OAUTH_TOKEN_ACCOUNT)
            .map_err(|e| SyncError::Api(format!("failed to delete OAuth token: {e}")))
    }

    /// Resolves an active Google Drive OAuth access token from the credential store.
    /// If the token is expired and a refresh token is present, automatically refreshes it,
    /// persists the refreshed bundle into the credential store, and returns the fresh access token.
    /// On refresh failure, never returns an expired token as valid, returning an actionable error instead.
    /// Also supports automatic migration from legacy credential store key `org.shellumi.sync / gdrive_oauth_token`.
    pub fn resolve_valid_token<T: HttpTransport>(
        store: &dyn crate::credential::CredentialStore,
        client: &GoogleDriveSyncClient<T>,
        current_time: u64,
    ) -> Result<String, SyncError> {
        static REFRESH_LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());
        let _guard = REFRESH_LOCK
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        if let Some(bundle) = Self::load_from_store(store)? {
            let Some(origin_client_id) = bundle.client_id.as_deref() else {
                tracing::warn!(
                    active_client_id = %client.client_id,
                    "Stored OAuth token has unbound client provenance; refusing to use unverified token"
                );
                return Err(SyncError::Api(format!(
                    "Stored Google Drive token has unverified client provenance. Please sign in again with active OAuth client '{}'.",
                    client.client_id
                )));
            };
            if origin_client_id != client.client_id {
                tracing::warn!(
                    origin_client_id,
                    active_client_id = %client.client_id,
                    "Stored OAuth token belongs to a different OAuth client; refusing to use or refresh with mismatched client"
                );
                return Err(SyncError::Api(format!(
                    "Stored Google Drive token belongs to OAuth client '{origin_client_id}', which does not match the active client '{}'. Please sign in again.",
                    client.client_id
                )));
            }
            if bundle.is_expired(current_time) {
                if let Some(ref _refresh) = bundle.refresh_token {
                    match client.refresh_token(&bundle, current_time) {
                        Ok(mut refreshed) => {
                            if refreshed.client_id.is_none() {
                                refreshed.client_id = bundle.client_id.clone();
                            }
                            refreshed.save_to_store(store).map_err(|e| {
                                tracing::error!(error = %e, "Failed to persist refreshed OAuth token");
                                SyncError::Api(format!(
                                    "Failed to persist refreshed Google Drive token: {e}"
                                ))
                            })?;
                            tracing::info!(
                                "Google Drive OAuth access token was expired and refreshed successfully"
                            );
                            return Ok(refreshed.access_token);
                        }
                        Err(_) => {
                            tracing::error!(
                                "Failed to refresh expired Google Drive OAuth token; refusing to use expired token"
                            );
                            return Err(SyncError::Api(
                                "Google Drive authentication token has expired and refresh failed. Please re-authenticate in Settings or the Setup Wizard.".into()
                            ));
                        }
                    }
                } else {
                    tracing::error!(
                        "Google Drive OAuth token has expired and no refresh token is available"
                    );
                    return Err(SyncError::Api(
                        "Google Drive authentication token has expired and cannot be refreshed. Please re-authenticate in Settings or the Setup Wizard.".into(),
                    ));
                }
            }
            return Ok(bundle.access_token);
        }

        // Backward compatibility: detect legacy store key with unproven provenance
        if let Ok(Some(secret)) = store.get_secret("org.shellumi.sync", "gdrive_oauth_token") {
            let token = secret.expose_secret().trim().to_string();
            if !token.is_empty() {
                return Err(SyncError::Api(
                    "Legacy Google Drive token detected with unverified provenance. Please re-authenticate in the Setup Wizard or Settings.".into(),
                ));
            }
        }

        // Optional environment variable fallback (only if no stored token)
        if let Ok(token) =
            std::env::var("SHELLUMI_GDRIVE_TOKEN").or_else(|_| std::env::var("GOOGLE_DRIVE_TOKEN"))
        {
            if !token.trim().is_empty() {
                return Ok(token);
            }
        }

        Err(SyncError::Api(
            "Google Drive OAuth token not found. Please authenticate with Google Drive in the Setup Wizard or Settings.".into(),
        ))
    }
}

/// Typed authorization status of Google Drive OAuth integration.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum AuthorizationStatus {
    Unconfigured,
    Disconnected,
    Checking,
    WaitingForBrowser,
    ExchangingCode,
    Refreshing,
    Authorized,
    ReauthenticationRequired,
    Failed,
}

impl AuthorizationStatus {
    pub fn is_authorized(&self) -> bool {
        matches!(self, Self::Authorized)
    }
}

/// Typed classification of Google Drive API errors.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum GoogleDriveFailureKind {
    ServiceDisabled {
        project_id: Option<String>,
        help_url: Option<String>,
    },
    QuotaExceeded,
    InsufficientScope,
    PermissionDenied,
    RateLimited,
    NetworkUnavailable,
    Timeout,
    InvalidResponse,
    Other(String),
}

impl GoogleDriveFailureKind {
    pub fn parse_from_error(status_code: u16, body: &str) -> Self {
        #[derive(Deserialize)]
        struct GoogleErrorRoot {
            error: Option<GoogleErrorBody>,
        }
        #[derive(Deserialize)]
        struct GoogleErrorBody {
            #[allow(dead_code)]
            code: Option<u16>,
            status: Option<String>,
            errors: Option<Vec<GoogleSubError>>,
            details: Option<Vec<GoogleErrorDetail>>,
        }
        #[derive(Deserialize)]
        struct GoogleSubError {
            reason: Option<String>,
            #[allow(dead_code)]
            domain: Option<String>,
            #[serde(rename = "extendedHelp")]
            extended_help: Option<String>,
        }
        #[derive(Deserialize)]
        struct GoogleErrorDetail {
            #[allow(dead_code)]
            #[serde(rename = "@type")]
            type_url: Option<String>,
            reason: Option<String>,
            metadata: Option<std::collections::HashMap<String, String>>,
            links: Option<Vec<GoogleHelpLink>>,
        }
        #[derive(Deserialize)]
        struct GoogleHelpLink {
            url: Option<String>,
        }

        if let Ok(parsed) = serde_json::from_str::<GoogleErrorRoot>(body) {
            if let Some(err) = parsed.error {
                // Check details or sub-errors for SERVICE_DISABLED or accessNotConfigured
                let is_service_disabled = err.status.as_deref() == Some("PERMISSION_DENIED")
                    || err.errors.as_ref().is_some_and(|sub| {
                        sub.iter()
                            .any(|s| s.reason.as_deref() == Some("accessNotConfigured"))
                    })
                    || err.details.as_ref().is_some_and(|det| {
                        det.iter()
                            .any(|d| d.reason.as_deref() == Some("SERVICE_DISABLED"))
                    });

                if is_service_disabled {
                    let mut project_id = None;
                    let mut help_url = None;

                    if let Some(details) = err.details {
                        for d in details {
                            if let Some(meta) = d.metadata {
                                if let Some(consumer) = meta.get("consumer") {
                                    project_id =
                                        consumer.strip_prefix("projects/").map(|s| s.to_string());
                                }
                            }
                            if let Some(links) = d.links {
                                if let Some(link) = links.into_iter().next() {
                                    help_url = link.url;
                                }
                            }
                        }
                    }
                    if help_url.is_none() {
                        if let Some(subs) = err.errors {
                            for s in subs {
                                if s.extended_help.is_some() {
                                    help_url = s.extended_help;
                                    break;
                                }
                            }
                        }
                    }
                    return Self::ServiceDisabled {
                        project_id,
                        help_url,
                    };
                }

                if err.status.as_deref() == Some("RESOURCE_EXHAUSTED") || status_code == 429 {
                    return Self::RateLimited;
                }
            }
        }

        match status_code {
            401 => Self::PermissionDenied,
            403 => Self::PermissionDenied,
            429 => Self::RateLimited,
            500..=599 => Self::InvalidResponse,
            _ => Self::Other(body.chars().take(200).collect()),
        }
    }
}

/// Typed health status of Google Drive AppData backup storage.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum DriveHealth {
    Unknown,
    Checking,
    Available {
        backup_count: usize,
    },
    Offline {
        retryable: bool,
    },
    DiscoveryFailed {
        reason: String,
        kind: Option<GoogleDriveFailureKind>,
    },
}

impl DriveHealth {
    pub fn is_available(&self) -> bool {
        matches!(self, Self::Available { .. })
    }

    pub fn backup_count(&self) -> Option<usize> {
        match self {
            Self::Available { backup_count } => Some(*backup_count),
            _ => None,
        }
    }
}

/// Source of resolved Google OAuth configuration.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum GoogleOAuthConfigSource {
    AdvancedOverride,
    CredentialStore,
    PackagedBuild,
    Environment,
}

/// Validated Google OAuth desktop client configuration.
#[derive(Clone, PartialEq, Eq)]
pub struct GoogleOAuthConfig {
    pub client_id: String,
    pub client_secret: Option<String>,
    pub source: GoogleOAuthConfigSource,
}

impl fmt::Debug for GoogleOAuthConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("GoogleOAuthConfig")
            .field("client_id", &self.client_id)
            .field("has_client_secret", &self.client_secret.is_some())
            .field("source", &self.source)
            .finish()
    }
}

/// Validates a Google OAuth Client ID, rejecting empty values, whitespace, and placeholder IDs.
pub fn validate_google_client_id(raw: &str) -> Result<String, SyncError> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err(SyncError::Api(
            "Google OAuth Client ID cannot be empty.".into(),
        ));
    }
    if trimmed.chars().any(char::is_whitespace) {
        return Err(SyncError::Api(
            "Google OAuth Client ID must not contain whitespace.".into(),
        ));
    }
    if trimmed.eq_ignore_ascii_case("shellumi-desktop") {
        return Err(SyncError::Api(
            "Placeholder client ID 'shellumi-desktop' is not permitted.".into(),
        ));
    }
    Ok(trimmed.to_string())
}

/// Account identifier used when storing custom OAuth client configuration in the OS credential store.
pub const OAUTH_CUSTOM_CONFIG_ACCOUNT: &str = "oauth_custom_config";

#[derive(Serialize, Deserialize)]
struct StoredCustomOAuthConfig {
    client_id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    client_secret: Option<String>,
}

/// Parses a Google Cloud Desktop OAuth JSON export (`{"installed": {"client_id": ..., "client_secret": ...}}`).
pub fn parse_google_desktop_oauth_json(
    raw_json: &str,
) -> Result<(String, Option<String>), SyncError> {
    let val: serde_json::Value = serde_json::from_str(raw_json)
        .map_err(|e| SyncError::Api(format!("Invalid Google OAuth JSON: {e}")))?;
    let installed = val.get("installed").ok_or_else(|| {
        SyncError::Api("Google OAuth JSON must contain an 'installed' object.".into())
    })?;
    let raw_id = installed
        .get("client_id")
        .and_then(|v| v.as_str())
        .ok_or_else(|| {
            SyncError::Api("Google OAuth JSON 'installed' object is missing 'client_id'.".into())
        })?;
    let client_id = validate_google_client_id(raw_id)?;
    let client_secret = installed
        .get("client_secret")
        .and_then(|v| v.as_str())
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string);
    Ok((client_id, client_secret))
}

/// Persists custom Google OAuth client configuration (including optional client secret)
/// into the OS credential store without logging secrets.
pub fn save_custom_google_oauth_config(
    store: &dyn crate::credential::CredentialStore,
    client_id: &str,
    client_secret: Option<&str>,
) -> Result<GoogleOAuthConfig, SyncError> {
    let validated_id = validate_google_client_id(client_id)?;
    let validated_secret = client_secret
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string);
    let payload = serde_json::to_string(&StoredCustomOAuthConfig {
        client_id: validated_id.clone(),
        client_secret: validated_secret.clone(),
    })
    .map_err(|e| SyncError::Api(format!("Failed to serialize custom OAuth config: {e}")))?;
    store
        .set_secret(OAUTH_TOKEN_SERVICE, OAUTH_CUSTOM_CONFIG_ACCOUNT, &payload)
        .map_err(|e| SyncError::Api(format!("Failed to save custom OAuth config: {e}")))?;
    OAuthTokenBundle::save_client_id(store, &validated_id)?;
    Ok(GoogleOAuthConfig {
        client_id: validated_id,
        client_secret: validated_secret,
        source: GoogleOAuthConfigSource::CredentialStore,
    })
}

/// Loads persisted custom Google OAuth client configuration from the OS credential store.
pub fn load_custom_google_oauth_config(
    store: &dyn crate::credential::CredentialStore,
) -> Result<Option<GoogleOAuthConfig>, SyncError> {
    let Some(secret) = store
        .get_secret(OAUTH_TOKEN_SERVICE, OAUTH_CUSTOM_CONFIG_ACCOUNT)
        .map_err(|e| SyncError::Api(format!("Failed to load custom OAuth config: {e}")))?
    else {
        return Ok(None);
    };
    let parsed: StoredCustomOAuthConfig =
        serde_json::from_str(secret.expose_secret()).map_err(|e| {
            SyncError::Api(format!(
                "Corrupt custom OAuth config in credential store: {e}"
            ))
        })?;
    let client_id = validate_google_client_id(&parsed.client_id)?;
    let client_secret = parsed
        .client_secret
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty());
    Ok(Some(GoogleOAuthConfig {
        client_id,
        client_secret,
        source: GoogleOAuthConfigSource::CredentialStore,
    }))
}

/// Checks the embedded Desktop OAuth configuration without accessing a vault or
/// credential store, and without exposing the embedded values.
pub fn has_packaged_google_oauth_config() -> bool {
    option_env!("SHELLUMI_GOOGLE_OAUTH_CLIENT_ID")
        .is_some_and(|id| validate_google_client_id(id.trim()).is_ok())
        && option_env!("SHELLUMI_GOOGLE_OAUTH_CLIENT_SECRET")
            .is_some_and(|secret| !secret.trim().is_empty())
}

/// Canonical Google OAuth configuration resolver shared by wizard, Settings, restore, sync, and refresh.
///
/// Precedence:
/// 1. Explicit advanced developer/self-build override (`advanced_override`)
/// 2. Persisted custom OAuth client configuration in OS credential store (including optional secret)
/// 3. Packaged application configuration (`SHELLUMI_GOOGLE_OAUTH_CLIENT_ID` at build time)
/// 4. Documented development environment variable (`SHELLUMI_GOOGLE_CLIENT_ID`)
/// 5. Legacy client ID saved in the OS credential store
pub fn resolve_google_oauth_config(
    store: &dyn crate::credential::CredentialStore,
    advanced_override: Option<(&str, Option<&str>)>,
) -> Result<Option<GoogleOAuthConfig>, SyncError> {
    if let Some((raw_id, raw_secret)) = advanced_override {
        let trimmed = raw_id.trim();
        if !trimmed.is_empty() {
            let client_id = validate_google_client_id(trimmed)?;
            let client_secret = raw_secret
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(str::to_string);
            return Ok(Some(GoogleOAuthConfig {
                client_id,
                client_secret,
                source: GoogleOAuthConfigSource::AdvancedOverride,
            }));
        }
    }

    if let Ok(Some(custom)) = load_custom_google_oauth_config(store) {
        if custom.client_secret.is_some() {
            return Ok(Some(custom));
        }
        // Do not let a legacy incomplete override hide a complete packaged
        // configuration for the same OAuth client. Never mix different IDs.
        if option_env!("SHELLUMI_GOOGLE_OAUTH_CLIENT_ID") != Some(custom.client_id.as_str())
            || option_env!("SHELLUMI_GOOGLE_OAUTH_CLIENT_SECRET")
                .is_none_or(|secret| secret.trim().is_empty())
        {
            return Ok(Some(custom));
        }
    }

    if let Some(pkg_id) = option_env!("SHELLUMI_GOOGLE_OAUTH_CLIENT_ID") {
        let trimmed = pkg_id.trim();
        if !trimmed.is_empty() {
            if let Ok(client_id) = validate_google_client_id(trimmed) {
                let client_secret = option_env!("SHELLUMI_GOOGLE_OAUTH_CLIENT_SECRET")
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .map(str::to_string);
                return Ok(Some(GoogleOAuthConfig {
                    client_id,
                    client_secret,
                    source: GoogleOAuthConfigSource::PackagedBuild,
                }));
            }
        }
    }

    if let Ok(env_id) = std::env::var("SHELLUMI_GOOGLE_CLIENT_ID") {
        let trimmed = env_id.trim();
        if !trimmed.is_empty() {
            let client_id = validate_google_client_id(trimmed)?;
            let client_secret = std::env::var("SHELLUMI_GOOGLE_CLIENT_SECRET")
                .ok()
                .map(|s| s.trim().to_string())
                .filter(|s| !s.is_empty());
            return Ok(Some(GoogleOAuthConfig {
                client_id,
                client_secret,
                source: GoogleOAuthConfigSource::Environment,
            }));
        }
    }

    if let Ok(Some(stored_id)) = OAuthTokenBundle::load_client_id(store) {
        if let Ok(client_id) = validate_google_client_id(&stored_id) {
            return Ok(Some(GoogleOAuthConfig {
                client_id,
                client_secret: None,
                source: GoogleOAuthConfigSource::CredentialStore,
            }));
        }
    }

    Ok(None)
}

/// Service name used when storing OAuth token bundles in the platform credential store.
pub const OAUTH_TOKEN_SERVICE: &str = "shellumi.sync.google";

/// Account identifier used when storing OAuth token bundles in the platform credential store.
pub const OAUTH_TOKEN_ACCOUNT: &str = "oauth_token_bundle";

/// Account identifier used when storing the OAuth client ID in the platform credential store.
pub const OAUTH_CLIENT_ID_ACCOUNT: &str = "oauth_client_id";

/// Comparison status between local and remote sync records.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DiffStatus {
    Identical,
    LocalOnly,
    RemoteOnly,
    LocalNewer,
    RemoteNewer,
    Conflict,
}

impl fmt::Display for DiffStatus {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Identical => f.write_str("identical"),
            Self::LocalOnly => f.write_str("local_only"),
            Self::RemoteOnly => f.write_str("remote_only"),
            Self::LocalNewer => f.write_str("local_newer"),
            Self::RemoteNewer => f.write_str("remote_newer"),
            Self::Conflict => f.write_str("conflict"),
        }
    }
}

/// Detailed difference summary for a sync record between local database and remote snapshot.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct RecordDiffSummary {
    pub object_id: String,
    pub entity_type: SyncEntityType,
    pub status: DiffStatus,
    pub local_version: Option<u64>,
    pub remote_version: Option<u64>,
    pub local_updated_at: Option<u64>,
    pub remote_updated_at: Option<u64>,
}

/// Compares a local set of sync records against a remote set to compute record-level differences.
/// If a passphrase is provided, decrypts envelopes for matching records to verify whether
/// the underlying entity payload data is identical even across independently exported vaults.
pub fn diff_sync_records_with_passphrase(
    local_records: &[SyncRecord],
    remote_records: &[SyncRecord],
    passphrase: Option<&str>,
) -> Vec<RecordDiffSummary> {
    let mut summaries = Vec::new();
    let mut seen_remote = std::collections::HashSet::new();

    for local in local_records {
        let remote = remote_records
            .iter()
            .find(|r| r.object_id == local.object_id);
        let status = match remote {
            None => DiffStatus::LocalOnly,
            Some(rem) => {
                seen_remote.insert(&rem.object_id);

                let are_identical_content = if let (Some(pass), Some(loc_env), Some(rem_env)) =
                    (passphrase, &local.envelope, &rem.envelope)
                {
                    let loc_val: Result<serde_json::Value, _> = decrypt_entity(pass, loc_env);
                    let rem_val: Result<serde_json::Value, _> = decrypt_entity(pass, rem_env);
                    match (loc_val, rem_val) {
                        (Ok(lv), Ok(rv)) => lv == rv,
                        _ => false,
                    }
                } else {
                    false
                };

                if are_identical_content && local.deleted == rem.deleted {
                    DiffStatus::Identical
                } else {
                    match determine_sync_action(Some(local), rem) {
                        SyncAction::InSync => DiffStatus::Identical,
                        SyncAction::UploadLocal => DiffStatus::LocalNewer,
                        SyncAction::ApplyRemote => DiffStatus::RemoteNewer,
                        SyncAction::Conflict => DiffStatus::Conflict,
                    }
                }
            }
        };

        summaries.push(RecordDiffSummary {
            object_id: local.object_id.clone(),
            entity_type: local.entity_type,
            status,
            local_version: Some(local.version),
            remote_version: remote.map(|r| r.version),
            local_updated_at: Some(local.updated_at),
            remote_updated_at: remote.map(|r| r.updated_at),
        });
    }

    for remote in remote_records {
        if !seen_remote.contains(&remote.object_id) {
            summaries.push(RecordDiffSummary {
                object_id: remote.object_id.clone(),
                entity_type: remote.entity_type,
                status: DiffStatus::RemoteOnly,
                local_version: None,
                remote_version: Some(remote.version),
                local_updated_at: None,
                remote_updated_at: Some(remote.updated_at),
            });
        }
    }

    summaries.sort_by(|a, b| a.object_id.cmp(&b.object_id));
    summaries
}

/// Compares a local set of sync records against a remote set to compute record-level differences.
pub fn diff_sync_records(
    local_records: &[SyncRecord],
    remote_records: &[SyncRecord],
) -> Vec<RecordDiffSummary> {
    diff_sync_records_with_passphrase(local_records, remote_records, None)
}

/// User's resolution choice when resolving conflicting sync records.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ConflictResolutionChoice {
    /// Keep the local record, incrementing its version to override remote.
    KeepLocal,
    /// Accept the remote record, replacing the local record.
    AcceptRemote,
}

impl fmt::Display for ConflictResolutionChoice {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::KeepLocal => f.write_str("Keep Local"),
            Self::AcceptRemote => f.write_str("Accept Remote"),
        }
    }
}

/// Resolves a single conflict between local and remote records based on user's choice.
pub fn resolve_record_conflict(
    local: &SyncRecord,
    remote: &SyncRecord,
    choice: ConflictResolutionChoice,
    now: u64,
) -> SyncRecord {
    match choice {
        ConflictResolutionChoice::KeepLocal => {
            let mut resolved = local.clone();
            resolved.version = local.version.max(remote.version) + 1;
            resolved.updated_at = now;
            resolved
        }
        ConflictResolutionChoice::AcceptRemote => remote.clone(),
    }
}

/// Extracts a user-friendly summary string of a record's entity contents.
pub fn format_record_summary(passphrase: Option<&str>, record: &SyncRecord) -> String {
    if record.deleted {
        return format!("{} (Deleted / Tombstone)", record.object_id);
    }
    let Some(envelope) = &record.envelope else {
        return format!("{} (No payload)", record.object_id);
    };
    let Some(pass) = passphrase else {
        return format!("{} [Encrypted]", record.object_id);
    };
    match decrypt_entity::<serde_json::Value>(pass, envelope) {
        Ok(val) => {
            if let Some(obj) = val.as_object() {
                match record.entity_type {
                    SyncEntityType::Host => {
                        let name = obj
                            .get("name")
                            .and_then(|v| v.as_str())
                            .unwrap_or(&record.object_id);
                        let host = obj
                            .get("hostname")
                            .and_then(|v| v.as_str())
                            .unwrap_or("unknown");
                        let user = obj
                            .get("username")
                            .and_then(|v| v.as_str())
                            .unwrap_or("user");
                        let port = obj.get("port").and_then(|v| v.as_u64()).unwrap_or(22);
                        format!("{name} ({user}@{host}:{port})")
                    }
                    SyncEntityType::Group => {
                        let name = obj
                            .get("name")
                            .and_then(|v| v.as_str())
                            .unwrap_or(&record.object_id);
                        format!("{name} (Group)")
                    }
                    SyncEntityType::Tunnel => {
                        let name = obj
                            .get("name")
                            .and_then(|v| v.as_str())
                            .unwrap_or(&record.object_id);
                        let ftype = obj
                            .get("forwarding_type")
                            .and_then(|v| v.as_str())
                            .unwrap_or("tunnel");
                        let bport = obj.get("bind_port").and_then(|v| v.as_u64()).unwrap_or(0);
                        format!("{name} ({ftype}:{bport})")
                    }
                    SyncEntityType::Snippet => {
                        let name = obj
                            .get("name")
                            .and_then(|v| v.as_str())
                            .unwrap_or(&record.object_id);
                        let cmd = obj.get("command").and_then(|v| v.as_str()).unwrap_or("");
                        let short_cmd = if cmd.chars().take(31).count() > 30 {
                            format!("{}…", cmd.chars().take(27).collect::<String>())
                        } else {
                            cmd.to_string()
                        };
                        format!("{name} (`{short_cmd}`)")
                    }
                    SyncEntityType::SnippetPackage => {
                        let name = obj
                            .get("name")
                            .and_then(|v| v.as_str())
                            .unwrap_or(&record.object_id);
                        format!("Snippet package: {name}")
                    }
                    SyncEntityType::Workspace => {
                        let name = obj
                            .get("name")
                            .and_then(|v| v.as_str())
                            .unwrap_or(&record.object_id);
                        let layout = obj
                            .get("layout")
                            .and_then(|v| v.as_str())
                            .unwrap_or("single");
                        format!("Workspace: {name} ({layout})")
                    }
                    SyncEntityType::SharedVault => {
                        let name = obj
                            .get("name")
                            .and_then(|v| v.as_str())
                            .unwrap_or(&record.object_id);
                        let epoch = obj
                            .get("current_epoch")
                            .and_then(|v| v.as_u64())
                            .unwrap_or(1);
                        format!("{name} (Shared Vault, Epoch {epoch})")
                    }
                    SyncEntityType::TeamMember => {
                        let name = obj
                            .get("display_name")
                            .and_then(|v| v.as_str())
                            .unwrap_or(&record.object_id);
                        let role = obj.get("role").and_then(|v| v.as_str()).unwrap_or("member");
                        format!("{name} ({role})")
                    }
                    SyncEntityType::AuditRecord => {
                        let action = obj
                            .get("action")
                            .and_then(|v| v.as_str())
                            .unwrap_or("audit");
                        let actor = obj
                            .get("actor_id")
                            .and_then(|v| v.as_str())
                            .unwrap_or("actor");
                        format!("{action} by {actor}")
                    }
                    SyncEntityType::CloudProvider => {
                        let name = obj
                            .get("name")
                            .and_then(|v| v.as_str())
                            .unwrap_or(&record.object_id);
                        let kind = obj.get("kind").and_then(|v| v.as_str()).unwrap_or("cloud");
                        format!("{name} (Cloud Provider: {kind})")
                    }
                    SyncEntityType::Identity => {
                        let name = obj
                            .get("name")
                            .and_then(|v| v.as_str())
                            .unwrap_or(&record.object_id);
                        let user = obj
                            .get("username")
                            .and_then(|v| v.as_str())
                            .unwrap_or("user");
                        format!("Identity: {name} ({user})")
                    }
                }
            } else {
                record.object_id.clone()
            }
        }
        Err(_) => format!("{} [Decryption Failed]", record.object_id),
    }
}

/// Human-readable representation of a conflicting item for UI inspection.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ConflictItemView {
    pub object_id: String,
    pub entity_type: SyncEntityType,
    pub local_version: u64,
    pub remote_version: u64,
    pub local_updated_at: u64,
    pub remote_updated_at: u64,
    pub local_summary: String,
    pub remote_summary: String,
    #[serde(default)]
    pub local_raw_json: Option<String>,
    #[serde(default)]
    pub remote_raw_json: Option<String>,
    /// Fixed field labels only. Never include credential values or envelopes.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub changed_fields: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub revision_context: Option<String>,
}

impl ConflictItemView {
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        object_id: impl Into<String>,
        entity_type: SyncEntityType,
        local_version: u64,
        remote_version: u64,
        local_updated_at: u64,
        remote_updated_at: u64,
        local_summary: impl Into<String>,
        remote_summary: impl Into<String>,
    ) -> Self {
        Self {
            object_id: object_id.into(),
            entity_type,
            local_version,
            remote_version,
            local_updated_at,
            remote_updated_at,
            local_summary: local_summary.into(),
            remote_summary: remote_summary.into(),
            local_raw_json: None,
            remote_raw_json: None,
            changed_fields: Vec::new(),
            revision_context: None,
        }
    }

    pub fn with_raw_json(
        mut self,
        local_raw_json: Option<String>,
        remote_raw_json: Option<String>,
    ) -> Self {
        self.local_raw_json = local_raw_json;
        self.remote_raw_json = remote_raw_json;
        self
    }
}

fn conflict_changed_fields(
    kind: SyncEntityType,
    local: Option<&serde_json::Value>,
    remote: Option<&serde_json::Value>,
    deleted_changed: bool,
) -> Vec<String> {
    let fields: &[(&str, &[&str])] = match kind {
        SyncEntityType::Host => &[
            ("name", &["name"]),
            ("address or port", &["hostname", "port"]),
            ("username", &["username"]),
            ("protocol", &["protocol"]),
            ("group", &["group_name", "group_sync_id"]),
            ("tags", &["tags"]),
            ("jump host", &["jump_host"]),
            (
                "startup snippet",
                &["startup_snippet_name", "startup_snippet_sync_id"],
            ),
            (
                "identity assignment",
                &[
                    "identity_name",
                    "identity_sync_id",
                    "auth_dependency_unresolved",
                ],
            ),
            ("connection settings", &["protocol_config"]),
            ("saved password", &["vault_password", "password_secret_ref"]),
        ],
        SyncEntityType::Identity => &[
            ("name", &["name"]),
            ("username", &["username"]),
            (
                "sign-in method or key settings",
                &[
                    "auth_method",
                    "ssh_key_path",
                    "key_path",
                    "certificate_path",
                ],
            ),
            ("saved password", &["vault_password", "password_secret_ref"]),
            ("vault SSH key", &["vault_ssh_key"]),
        ],
        _ => return Vec::new(),
    };
    if deleted_changed {
        return vec!["deleted on one side".into()];
    }
    let (Some(local), Some(remote)) = (local, remote) else {
        return Vec::new();
    };
    let mut changes: Vec<String> = fields
        .iter()
        .filter(|(_, keys)| keys.iter().any(|key| local.get(*key) != remote.get(*key)))
        .map(|(label, _)| (*label).to_string())
        .collect();
    if let (Some(local), Some(remote)) = (local.as_object(), remote.as_object()) {
        if local.keys().chain(remote.keys()).any(|key| {
            !fields.iter().any(|(_, keys)| keys.contains(&key.as_str()))
                && local.get(key) != remote.get(key)
        }) {
            changes.push("other settings".into());
        }
    }
    changes
}

/// Builds human-readable `ConflictItemView` models for all conflicting items between local and remote records.
pub fn build_conflict_item_views(
    local_records: &[SyncRecord],
    remote_records: &[SyncRecord],
    passphrase: Option<&str>,
) -> Vec<ConflictItemView> {
    let diffs = diff_sync_records_with_passphrase(local_records, remote_records, passphrase);
    let mut views = Vec::new();

    for diff in diffs {
        if diff.status == DiffStatus::Conflict {
            let local = local_records.iter().find(|r| r.object_id == diff.object_id);
            let remote = remote_records
                .iter()
                .find(|r| r.object_id == diff.object_id);

            if let (Some(loc), Some(rem)) = (local, remote) {
                let decode = |record: &SyncRecord| {
                    passphrase.and_then(|pw| {
                        let envelope = record.envelope.as_ref()?;
                        decrypt_entity::<serde_json::Value>(pw, envelope).ok()
                    })
                };
                let local_payload = decode(loc);
                let remote_payload = decode(rem);
                let changed_fields = conflict_changed_fields(
                    diff.entity_type,
                    local_payload.as_ref(),
                    remote_payload.as_ref(),
                    loc.deleted != rem.deleted,
                );
                // Only the snippet and tunnel renderers consume structured payloads.
                // Never put a host or identity credential envelope in the UI model.
                let raw_for_diff = |payload: Option<serde_json::Value>| {
                    matches!(
                        diff.entity_type,
                        SyncEntityType::Snippet | SyncEntityType::Tunnel
                    )
                    .then_some(payload)
                    .flatten()
                    .and_then(|value| serde_json::to_string(&value).ok())
                };
                let local_raw_json = raw_for_diff(local_payload);
                let remote_raw_json = raw_for_diff(remote_payload);

                views.push(ConflictItemView {
                    object_id: diff.object_id.clone(),
                    entity_type: diff.entity_type,
                    local_version: loc.version,
                    remote_version: rem.version,
                    local_updated_at: loc.updated_at,
                    remote_updated_at: rem.updated_at,
                    local_summary: format_record_summary(passphrase, loc),
                    remote_summary: format_record_summary(passphrase, rem),
                    local_raw_json,
                    remote_raw_json,
                    changed_fields,
                    revision_context: None,
                });
            }
        }
    }

    views
}

/// Trigger mechanism initiating a synchronization cycle.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SyncTrigger {
    /// Initial synchronization upon application startup.
    Startup,
    /// Explicit user action via UI button or CLI command.
    Manual,
    /// Periodic background timer tick.
    Periodic,
    /// Debounced trigger fired after local database modifications.
    LocalMutation,
}

impl fmt::Display for SyncTrigger {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Startup => f.write_str("startup"),
            Self::Manual => f.write_str("manual"),
            Self::Periodic => f.write_str("periodic"),
            Self::LocalMutation => f.write_str("local_mutation"),
        }
    }
}

/// Exponential backoff calculator for network resilience.
#[derive(Clone, Debug, PartialEq)]
pub struct SyncBackoff {
    pub initial_delay_secs: u64,
    pub max_delay_secs: u64,
    pub multiplier: f64,
}

impl Default for SyncBackoff {
    fn default() -> Self {
        Self {
            initial_delay_secs: 5,
            max_delay_secs: 300,
            multiplier: 2.0,
        }
    }
}

impl SyncBackoff {
    pub fn new(initial_delay_secs: u64, max_delay_secs: u64, multiplier: f64) -> Self {
        Self {
            initial_delay_secs,
            max_delay_secs,
            multiplier,
        }
    }

    /// Calculates the backoff delay in seconds for a given consecutive failure count.
    pub fn compute_delay_secs(&self, consecutive_failures: u32) -> u64 {
        if consecutive_failures == 0 {
            return 0;
        }
        let factor = self.multiplier.powi((consecutive_failures - 1) as i32);
        let delay = (self.initial_delay_secs as f64 * factor) as u64;
        delay.min(self.max_delay_secs)
    }
}

/// Coordinates synchronization timing, debounced local mutations, and backoff states.
#[derive(Clone, Debug, PartialEq)]
pub struct SyncScheduler {
    pub last_sync_time: Option<u64>,
    pub consecutive_failures: u32,
    pub backoff: SyncBackoff,
    pub debounce_secs: u64,
    pub periodic_interval_secs: u64,
    pub pending_mutation: bool,
    pub mutation_deadline: Option<u64>,
}

impl Default for SyncScheduler {
    fn default() -> Self {
        Self::new(5, 300)
    }
}

impl SyncScheduler {
    pub fn new(debounce_secs: u64, periodic_interval_secs: u64) -> Self {
        Self {
            last_sync_time: None,
            consecutive_failures: 0,
            backoff: SyncBackoff::default(),
            debounce_secs,
            periodic_interval_secs,
            pending_mutation: false,
            mutation_deadline: None,
        }
    }

    /// Records a local database mutation and arms the debounce timer.
    pub fn notify_local_mutation(&mut self, current_time: u64) {
        self.pending_mutation = true;
        if self.mutation_deadline.is_none() {
            self.mutation_deadline = Some(current_time.saturating_add(self.debounce_secs));
        }
    }

    /// Determines whether a sync is due given the current time.
    pub fn check_trigger(&self, current_time: u64) -> Option<SyncTrigger> {
        // 1. Backoff check if recent failures occurred
        if self.consecutive_failures > 0 {
            if let Some(last_attempt) = self.last_sync_time {
                let required_delay = self.backoff.compute_delay_secs(self.consecutive_failures);
                if current_time < last_attempt.saturating_add(required_delay) {
                    return None;
                }
            }
        }

        // 2. Local mutation debounce check
        if self.pending_mutation {
            if let Some(deadline) = self.mutation_deadline {
                if current_time >= deadline {
                    return Some(SyncTrigger::LocalMutation);
                }
            }
        }

        // 3. Startup sync if never run
        if self.last_sync_time.is_none() {
            return Some(SyncTrigger::Startup);
        }

        // 4. Periodic interval sync
        if let Some(last) = self.last_sync_time {
            if current_time >= last.saturating_add(self.periodic_interval_secs) {
                return Some(SyncTrigger::Periodic);
            }
        }

        None
    }

    /// Records a successful sync cycle, resetting failures and pending mutations.
    pub fn record_success(&mut self, current_time: u64) {
        self.last_sync_time = Some(current_time);
        self.consecutive_failures = 0;
        self.pending_mutation = false;
        self.mutation_deadline = None;
    }

    /// Records a failed sync cycle, incrementing consecutive failure count.
    pub fn record_failure(&mut self, current_time: u64) {
        self.last_sync_time = Some(current_time);
        self.consecutive_failures = self.consecutive_failures.saturating_add(1);
    }
}

/// Minimal percent-encoder for application/x-www-form-urlencoded strings.
pub fn url_encode(input: &str) -> String {
    let mut encoded = String::with_capacity(input.len());
    for byte in input.bytes() {
        match byte {
            b'a'..=b'z' | b'A'..=b'Z' | b'0'..=b'9' | b'-' | b'_' | b'.' | b'~' => {
                encoded.push(byte as char);
            }
            _ => {
                encoded.push_str(&format!("%{:02X}", byte));
            }
        }
    }
    encoded
}

/// Representation of an outgoing HTTP request decoupled from any specific network runtime.
#[derive(Clone, PartialEq, Eq)]
pub struct HttpRequest {
    pub method: String,
    pub url: String,
    pub headers: Vec<(String, String)>,
    pub body: Vec<u8>,
}

// The request may carry OAuth authorization codes, tokens, and private
// headers. Debug formatting must be safe even outside the tracing subscriber.
impl std::fmt::Debug for HttpRequest {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("HttpRequest")
            .field("header_count", &self.headers.len())
            .field("body_len", &self.body.len())
            .finish_non_exhaustive()
    }
}

impl HttpRequest {
    pub fn get(url: impl Into<String>) -> Self {
        Self {
            method: "GET".to_string(),
            url: url.into(),
            headers: Vec::new(),
            body: Vec::new(),
        }
    }

    pub fn post(url: impl Into<String>, body: Vec<u8>) -> Self {
        Self {
            method: "POST".to_string(),
            url: url.into(),
            headers: Vec::new(),
            body,
        }
    }

    pub fn patch(url: impl Into<String>, body: Vec<u8>) -> Self {
        Self {
            method: "PATCH".to_string(),
            url: url.into(),
            headers: Vec::new(),
            body,
        }
    }

    pub fn delete(url: impl Into<String>) -> Self {
        Self {
            method: "DELETE".to_string(),
            url: url.into(),
            headers: Vec::new(),
            body: Vec::new(),
        }
    }

    pub fn with_header(mut self, key: impl Into<String>, val: impl Into<String>) -> Self {
        self.headers.push((key.into(), val.into()));
        self
    }

    pub fn body_str(&self) -> Result<&str, SyncError> {
        std::str::from_utf8(&self.body)
            .map_err(|e| SyncError::Deserialization(format!("invalid UTF-8 request body: {e}")))
    }
}

/// Representation of an incoming HTTP response.
#[derive(Clone, PartialEq, Eq)]
pub struct HttpResponse {
    pub status_code: u16,
    pub headers: Vec<(String, String)>,
    pub body: Vec<u8>,
}

impl std::fmt::Debug for HttpResponse {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("HttpResponse")
            .field("status_code", &self.status_code)
            .field("header_count", &self.headers.len())
            .field("body_len", &self.body.len())
            .finish_non_exhaustive()
    }
}

impl HttpResponse {
    pub fn new(status_code: u16, body: impl Into<Vec<u8>>) -> Self {
        Self {
            status_code,
            headers: Vec::new(),
            body: body.into(),
        }
    }

    pub fn with_header(mut self, key: impl Into<String>, val: impl Into<String>) -> Self {
        self.headers.push((key.into(), val.into()));
        self
    }

    pub fn body_str(&self) -> Result<&str, SyncError> {
        std::str::from_utf8(&self.body)
            .map_err(|e| SyncError::Deserialization(format!("invalid UTF-8 response: {e}")))
    }
}

/// Abstract HTTP transport trait allowing mocked, sandboxed, and production network execution.
pub trait HttpTransport: Send + Sync {
    fn send(&self, request: HttpRequest) -> Result<HttpResponse, SyncError>;
}

/// Google Drive file metadata for files within the application data folder.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct DriveFileMetadata {
    pub id: String,
    pub name: String,
    #[serde(rename = "mimeType", default)]
    pub mime_type: String,
    #[serde(rename = "modifiedTime", default)]
    pub modified_time: Option<String>,
    #[serde(default)]
    pub size: Option<String>,
}

/// Builds an HTTP POST request to exchange an OAuth authorization code for tokens.
pub fn build_token_exchange_request(
    client_id: &str,
    code: &str,
    code_verifier: &str,
    redirect_uri: &str,
) -> HttpRequest {
    build_token_exchange_request_with_secret(client_id, None, code, code_verifier, redirect_uri)
}

/// Builds an HTTP POST request to exchange an OAuth authorization code for tokens, with optional desktop client secret.
pub fn build_token_exchange_request_with_secret(
    client_id: &str,
    client_secret: Option<&str>,
    code: &str,
    code_verifier: &str,
    redirect_uri: &str,
) -> HttpRequest {
    let mut form_body = format!(
        "client_id={}&code={}&code_verifier={}&redirect_uri={}&grant_type=authorization_code",
        url_encode(client_id),
        url_encode(code),
        url_encode(code_verifier),
        url_encode(redirect_uri),
    );
    if let Some(secret) = client_secret.filter(|s| !s.trim().is_empty()) {
        form_body.push_str(&format!("&client_secret={}", url_encode(secret.trim())));
    }
    HttpRequest::post(
        "https://oauth2.googleapis.com/token",
        form_body.into_bytes(),
    )
    .with_header("Content-Type", "application/x-www-form-urlencoded")
}

/// Parses the response from Google's token exchange endpoint into an `OAuthTokenBundle`.
pub fn parse_token_exchange_response(
    resp: &HttpResponse,
    current_time: u64,
) -> Result<OAuthTokenBundle, SyncError> {
    if resp.status_code != 200 {
        return Err(SyncError::Http(
            resp.status_code,
            resp.body_str()
                .unwrap_or("token exchange failed")
                .to_string(),
        ));
    }
    #[derive(Deserialize)]
    struct TokenResponse {
        access_token: String,
        refresh_token: Option<String>,
        expires_in: Option<u64>,
        scope: Option<String>,
    }
    let parsed: TokenResponse = serde_json::from_slice(&resp.body)
        .map_err(|e| SyncError::Deserialization(format!("invalid token response JSON: {e}")))?;

    Ok(OAuthTokenBundle::new(
        parsed.access_token,
        parsed.refresh_token,
        parsed.expires_in,
        parsed.scope,
        current_time,
    ))
}

/// Builds an HTTP POST request to refresh an expired access token using a refresh token.
pub fn build_token_refresh_request(client_id: &str, refresh_token: &str) -> HttpRequest {
    build_token_refresh_request_with_secret(client_id, None, refresh_token)
}

/// Builds an HTTP POST request to refresh an expired access token, with optional desktop client secret.
pub fn build_token_refresh_request_with_secret(
    client_id: &str,
    client_secret: Option<&str>,
    refresh_token: &str,
) -> HttpRequest {
    let mut form_body = format!(
        "client_id={}&refresh_token={}&grant_type=refresh_token",
        url_encode(client_id),
        url_encode(refresh_token),
    );
    if let Some(secret) = client_secret.filter(|s| !s.trim().is_empty()) {
        form_body.push_str(&format!("&client_secret={}", url_encode(secret.trim())));
    }
    HttpRequest::post(
        "https://oauth2.googleapis.com/token",
        form_body.into_bytes(),
    )
    .with_header("Content-Type", "application/x-www-form-urlencoded")
}

/// Parses the response from Google's token refresh endpoint.
pub fn parse_token_refresh_response(
    resp: &HttpResponse,
    current_time: u64,
    existing_refresh_token: Option<String>,
) -> Result<OAuthTokenBundle, SyncError> {
    if resp.status_code != 200 {
        return Err(SyncError::Http(
            resp.status_code,
            resp.body_str()
                .unwrap_or("token refresh failed")
                .to_string(),
        ));
    }
    #[derive(Deserialize)]
    struct RefreshResponse {
        access_token: String,
        refresh_token: Option<String>,
        expires_in: Option<u64>,
        scope: Option<String>,
    }
    let parsed: RefreshResponse = serde_json::from_slice(&resp.body)
        .map_err(|e| SyncError::Deserialization(format!("invalid token response JSON: {e}")))?;

    Ok(OAuthTokenBundle::new(
        parsed.access_token,
        parsed.refresh_token.or(existing_refresh_token),
        parsed.expires_in,
        parsed.scope,
        current_time,
    ))
}

/// Legacy filename for Shellumi's single vault snapshot (retained for backward compatibility).
pub const DRIVE_LEGACY_APPDATA_FILENAME: &str = "shellumi_vault.json";

/// Standard filename for Shellumi's encrypted vault snapshot in the Google Drive appdata folder.
pub const DRIVE_APPDATA_FILENAME: &str = "shellumi_vault.json";

/// Computes the dedicated Google Drive AppData filename for a given vault ID.
pub fn drive_vault_filename(vault_id: &str) -> String {
    format!("shellumi_vault_{vault_id}.json")
}

/// Matches the Google Drive remote file for a specific vault ID, supporting backward compatibility
/// with legacy `shellumi_vault.json` for the default vault.
pub fn find_drive_vault_file<'a>(
    files: &'a [DriveFileMetadata],
    vault_id: &str,
) -> Option<&'a DriveFileMetadata> {
    let expected = drive_vault_filename(vault_id);
    if let Some(f) = files.iter().find(|f| f.name == expected) {
        return Some(f);
    }
    // Backward compatibility: If looking for default vault, check legacy filename
    if vault_id == "legacy-local" || vault_id == "default" {
        files
            .iter()
            .find(|f| f.name == DRIVE_LEGACY_APPDATA_FILENAME)
    } else {
        None
    }
}

/// Lists all vault IDs that have available snapshots in the Google Drive Application Data folder.
pub fn list_drive_vault_ids(files: &[DriveFileMetadata]) -> Vec<String> {
    let mut ids = Vec::new();
    for f in files {
        if f.name == DRIVE_LEGACY_APPDATA_FILENAME {
            if !ids.iter().any(|id| id == "legacy-local") {
                ids.push("legacy-local".to_string());
            }
        } else if let Some(stripped) = f.name.strip_prefix("shellumi_vault_") {
            if let Some(vid) = stripped.strip_suffix(".json") {
                if !ids.iter().any(|id| id == vid) {
                    ids.push(vid.to_string());
                }
            }
        }
    }
    ids
}

/// Builds an HTTP GET request to list files in the Google Drive Application Data folder.
pub fn build_list_appdata_files_request(access_token: &str) -> HttpRequest {
    let url = "https://www.googleapis.com/drive/v3/files?spaces=appDataFolder&fields=nextPageToken,incompleteSearch,files(id,name,mimeType,modifiedTime,size)";
    HttpRequest::get(url).with_header("Authorization", format!("Bearer {access_token}"))
}

/// Parses the file list response from Google Drive.
pub fn parse_list_files_response(resp: &HttpResponse) -> Result<Vec<DriveFileMetadata>, SyncError> {
    if resp.status_code != 200 {
        return Err(SyncError::Http(
            resp.status_code,
            resp.body_str().unwrap_or("list files failed").to_string(),
        ));
    }
    #[derive(Deserialize)]
    struct FileListResponse {
        #[serde(default)]
        files: Vec<DriveFileMetadata>,
    }
    let parsed: FileListResponse = serde_json::from_slice(&resp.body)
        .map_err(|e| SyncError::Deserialization(format!("invalid file list JSON: {e}")))?;
    Ok(parsed.files)
}

/// Builds an HTTP GET request to download file content from Google Drive.
pub fn build_download_file_request(access_token: &str, file_id: &str) -> HttpRequest {
    let url = format!("https://www.googleapis.com/drive/v3/files/{file_id}?alt=media");
    HttpRequest::get(url).with_header("Authorization", format!("Bearer {access_token}"))
}

/// Parses the file download response from Google Drive.
pub fn parse_download_file_response(resp: &HttpResponse) -> Result<Vec<u8>, SyncError> {
    if resp.status_code != 200 {
        return Err(SyncError::Http(
            resp.status_code,
            resp.body_str()
                .unwrap_or("download file failed")
                .to_string(),
        ));
    }
    Ok(resp.body.clone())
}

/// Builds a multipart/related HTTP POST request to create a new file in the Drive appdata folder.
pub fn build_multipart_upload_request(
    access_token: &str,
    filename: &str,
    file_content: &[u8],
    boundary: &str,
) -> HttpRequest {
    let metadata_json = format!(
        "{{\"name\":\"{}\",\"parents\":[\"appDataFolder\"]}}",
        filename
    );
    let mut body = Vec::new();
    body.extend_from_slice(format!("--{boundary}\r\n").as_bytes());
    body.extend_from_slice(b"Content-Type: application/json; charset=UTF-8\r\n\r\n");
    body.extend_from_slice(metadata_json.as_bytes());
    body.extend_from_slice(format!("\r\n--{boundary}\r\n").as_bytes());
    body.extend_from_slice(b"Content-Type: application/json\r\n\r\n");
    body.extend_from_slice(file_content);
    body.extend_from_slice(format!("\r\n--{boundary}--\r\n").as_bytes());

    let url = "https://www.googleapis.com/upload/drive/v3/files?uploadType=multipart";
    HttpRequest::post(url, body)
        .with_header("Authorization", format!("Bearer {access_token}"))
        .with_header(
            "Content-Type",
            format!("multipart/related; boundary={boundary}"),
        )
}

/// Parses the response from creating or uploading a file on Google Drive.
pub fn parse_upload_file_response(resp: &HttpResponse) -> Result<DriveFileMetadata, SyncError> {
    if resp.status_code != 200 && resp.status_code != 201 {
        return Err(SyncError::Http(
            resp.status_code,
            resp.body_str().unwrap_or("upload file failed").to_string(),
        ));
    }
    let parsed: DriveFileMetadata = serde_json::from_slice(&resp.body)
        .map_err(|e| SyncError::Deserialization(format!("invalid upload response JSON: {e}")))?;
    Ok(parsed)
}

/// Builds an HTTP PATCH request to update the content of an existing file on Google Drive.
pub fn build_update_file_request(
    access_token: &str,
    file_id: &str,
    file_content: &[u8],
) -> HttpRequest {
    let url =
        format!("https://www.googleapis.com/upload/drive/v3/files/{file_id}?uploadType=media");
    HttpRequest::patch(url, file_content.to_vec())
        .with_header("Authorization", format!("Bearer {access_token}"))
        .with_header("Content-Type", "application/json")
}

/// Builds an HTTP DELETE request to delete a file from Google Drive.
pub fn build_delete_file_request(access_token: &str, file_id: &str) -> HttpRequest {
    let url = format!("https://www.googleapis.com/drive/v3/files/{file_id}");
    HttpRequest::delete(url).with_header("Authorization", format!("Bearer {access_token}"))
}

/// Execution plan determined before applying changes to Google Drive or local storage.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum SyncPlan {
    /// Remote has no vault file; upload local snapshot to Drive.
    UploadInitial,
    /// Local database is empty and remote vault exists; download remote snapshot to import.
    DownloadInitial { file_id: String },
    /// Local and remote vaults are identical; in sync, no network mutations needed.
    AlreadySynchronized,
    /// Remote has newer records; download remote vault and import into local store.
    ApplyRemoteUpdates { file_id: String },
    /// Local has newer records; upload updated local vault to Drive.
    UploadLocalUpdates { file_id: String },
    /// Conflicting records detected across devices; create backup snapshot and request resolution.
    ConflictDetected {
        file_id: String,
        conflicting_object_ids: Vec<String>,
    },
}

/// Planning accepts full vaults for independent metadata/envelope detection.
/// Record-only callers retain their existing API for non-cloud synchronization.
pub trait SyncPlanningInput {
    fn planning_records(&self) -> &[SyncRecord];
    fn planning_vault(&self) -> Option<&SyncVault> {
        None
    }
}
impl SyncPlanningInput for SyncVault {
    fn planning_records(&self) -> &[SyncRecord] {
        &self.records
    }
    fn planning_vault(&self) -> Option<&SyncVault> {
        Some(self)
    }
}
impl SyncPlanningInput for [SyncRecord] {
    fn planning_records(&self) -> &[SyncRecord] {
        self
    }
}
impl SyncPlanningInput for Vec<SyncRecord> {
    fn planning_records(&self) -> &[SyncRecord] {
        self
    }
}
impl<const N: usize> SyncPlanningInput for [SyncRecord; N] {
    fn planning_records(&self) -> &[SyncRecord] {
        self
    }
}

/// Evaluates local records against remote Drive files and remote snapshot to compute a safe sync plan.
pub fn plan_sync_cycle<L: SyncPlanningInput + ?Sized>(
    local: &L,
    remote_file: Option<&DriveFileMetadata>,
    remote_vault: Option<&SyncVault>,
    passphrase: Option<&str>,
) -> SyncPlan {
    let local_records = local.planning_records();
    let Some(remote_meta) = remote_file else {
        return SyncPlan::UploadInitial;
    };

    let Some(remote_vault) = remote_vault else {
        if local_records.is_empty() {
            return SyncPlan::DownloadInitial {
                file_id: remote_meta.id.clone(),
            };
        } else {
            return SyncPlan::ApplyRemoteUpdates {
                file_id: remote_meta.id.clone(),
            };
        }
    };

    let diffs = diff_sync_records_with_passphrase(local_records, &remote_vault.records, passphrase);

    let mut conflicts = Vec::new();
    let mut local_newer = false;
    let mut remote_newer = false;

    if let Some(local_vault) = local.planning_vault() {
        for (name, same, left, right) in [
            (
                "key",
                local_vault.key_envelope == remote_vault.key_envelope,
                local_vault.cloud_state.as_ref().map(|s| &s.key),
                remote_vault.cloud_state.as_ref().map(|s| &s.key),
            ),
            (
                "metadata",
                local_vault.encrypted_directory == remote_vault.encrypted_directory,
                local_vault.cloud_state.as_ref().map(|s| &s.metadata),
                remote_vault.cloud_state.as_ref().map(|s| &s.metadata),
            ),
        ] {
            match (left, right) {
                (Some(left), Some(right)) if left.head == right.head && same => {}
                (Some(left), Some(right))
                    if left.head != right.head && left.contains(&right.head) =>
                {
                    local_newer = true
                }
                (Some(left), Some(right))
                    if left.head != right.head && right.contains(&left.head) =>
                {
                    remote_newer = true
                }
                (None, None) if same => {}
                _ => conflicts.push(format!("vault:{name}")),
            }
        }
    }

    for d in diffs {
        match d.status {
            DiffStatus::Conflict => conflicts.push(d.object_id),
            DiffStatus::LocalOnly | DiffStatus::LocalNewer => local_newer = true,
            DiffStatus::RemoteOnly | DiffStatus::RemoteNewer => remote_newer = true,
            DiffStatus::Identical => {}
        }
    }

    if !conflicts.is_empty() {
        SyncPlan::ConflictDetected {
            file_id: remote_meta.id.clone(),
            conflicting_object_ids: conflicts,
        }
    } else if local_newer && !remote_newer {
        SyncPlan::UploadLocalUpdates {
            file_id: remote_meta.id.clone(),
        }
    } else if remote_newer && !local_newer {
        SyncPlan::ApplyRemoteUpdates {
            file_id: remote_meta.id.clone(),
        }
    } else if local_newer && remote_newer {
        // Both sides have changes on non-overlapping objects
        SyncPlan::UploadLocalUpdates {
            file_id: remote_meta.id.clone(),
        }
    } else {
        SyncPlan::AlreadySynchronized
    }
}

/// Detailed report from an automated sync cycle execution.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SyncExecutionReport {
    pub local_updated: usize,
    pub remote_updated: usize,
    pub conflicts_resolved: usize,
    pub duration_ms: u64,
    pub message: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub encrypted_directory: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub key_envelope: Option<EncryptedEnvelope>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cloud_state: Option<CloudState>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub snapshot: Option<Box<SyncVault>>,
}

impl SyncExecutionReport {
    pub fn synchronized_vault(&self, base: &SyncVault, records: Vec<SyncRecord>) -> SyncVault {
        if let Some(snapshot) = &self.snapshot {
            return (**snapshot).clone();
        }
        let mut vault = base.clone();
        vault.records = records;
        vault.encrypted_directory = self.encrypted_directory.clone();
        vault.key_envelope = self
            .key_envelope
            .clone()
            .or_else(|| base.key_envelope.clone());
        vault.cloud_state = self.cloud_state.clone();
        vault
    }
    pub fn has_local_changes(&self) -> bool {
        self.local_updated > 0 || self.snapshot.is_some()
    }
}

/// Result of evaluating or executing an end-to-end sync cycle.
#[derive(Clone, Debug, PartialEq, Eq)]
#[allow(clippy::large_enum_variant)]
pub enum SyncCycleResult {
    /// Both sides are already identical.
    AlreadySynchronized,
    /// Successfully synchronized without conflicts.
    Success {
        report: SyncExecutionReport,
        merged_records: Vec<SyncRecord>,
    },
    /// Unresolved conflicts detected; requires interactive visual resolution.
    Conflicts(Vec<ConflictItemView>),
    /// Authentication or encryption error.
    Error(String),
}

/// Executes a full synchronization cycle between local and remote sync records.
///
/// If conflicting records are found and `resolutions` is `None`, returns `SyncCycleResult::Conflicts`.
/// If `resolutions` is provided, each conflict is resolved according to the user's choice
/// (`KeepLocal` or `AcceptRemote`) and merged into the final record set.
pub fn execute_sync_cycle(
    local_records: &[SyncRecord],
    remote_records: &[SyncRecord],
    passphrase: &str,
    resolutions: Option<&[ConflictResolutionChoice]>,
) -> SyncCycleResult {
    let diffs = diff_sync_records_with_passphrase(local_records, remote_records, Some(passphrase));
    let mut conflicts = Vec::new();

    for d in &diffs {
        if d.status == DiffStatus::Conflict {
            conflicts.push(d.object_id.clone());
        }
    }

    if !conflicts.is_empty() {
        let Some(choices) = resolutions else {
            let conflict_views =
                build_conflict_item_views(local_records, remote_records, Some(passphrase));
            return SyncCycleResult::Conflicts(conflict_views);
        };

        if choices.len() != conflicts.len() {
            let conflict_views =
                build_conflict_item_views(local_records, remote_records, Some(passphrase));
            return SyncCycleResult::Conflicts(conflict_views);
        }
    }

    if diffs.iter().all(|d| d.status == DiffStatus::Identical) {
        return SyncCycleResult::AlreadySynchronized;
    }

    let mut merged = Vec::new();
    let mut local_applied = 0;
    let mut remote_uploaded = 0;
    let mut conflict_idx = 0;
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs();

    for d in diffs {
        match d.status {
            DiffStatus::Identical => {
                if let Some(r) = local_records
                    .iter()
                    .find(|rec| rec.object_id == d.object_id)
                {
                    merged.push(r.clone());
                }
            }
            DiffStatus::LocalOnly | DiffStatus::LocalNewer => {
                if let Some(r) = local_records
                    .iter()
                    .find(|rec| rec.object_id == d.object_id)
                {
                    merged.push(r.clone());
                    remote_uploaded += 1;
                }
            }
            DiffStatus::RemoteOnly | DiffStatus::RemoteNewer => {
                if let Some(r) = remote_records
                    .iter()
                    .find(|rec| rec.object_id == d.object_id)
                {
                    merged.push(r.clone());
                    local_applied += 1;
                }
            }
            DiffStatus::Conflict => {
                let choice = resolutions
                    .and_then(|r| r.get(conflict_idx))
                    .copied()
                    .unwrap_or(ConflictResolutionChoice::KeepLocal);
                conflict_idx += 1;

                let loc = local_records
                    .iter()
                    .find(|rec| rec.object_id == d.object_id);
                let rem = remote_records
                    .iter()
                    .find(|rec| rec.object_id == d.object_id);

                if let (Some(l), Some(r)) = (loc, rem) {
                    let resolved = resolve_record_conflict(l, r, choice, now);
                    match choice {
                        ConflictResolutionChoice::KeepLocal => remote_uploaded += 1,
                        ConflictResolutionChoice::AcceptRemote => local_applied += 1,
                    }
                    merged.push(resolved);
                }
            }
        }
    }

    let report = SyncExecutionReport {
        local_updated: local_applied,
        remote_updated: remote_uploaded,
        conflicts_resolved: conflict_idx,
        duration_ms: 10,
        message: format!(
            "Sync complete: {local_applied} local updated, {remote_uploaded} remote updated, {conflict_idx} conflicts resolved"
        ),
        encrypted_directory: None,
        key_envelope: None,
        cloud_state: None,
        snapshot: None,
    };

    SyncCycleResult::Success {
        report,
        merged_records: merged,
    }
}

/// High-level client for managing synchronization with Google Drive Application Data folder.
pub struct GoogleDriveSyncClient<T: HttpTransport> {
    default_lineage: Option<uuid::Uuid>,
    transport: T,
    client_id: String,
    client_secret: Option<String>,
}

impl<T: HttpTransport> GoogleDriveSyncClient<T> {
    pub fn new(transport: T, client_id: impl Into<String>) -> Self {
        Self {
            transport,
            default_lineage: None,
            client_id: client_id.into(),
            client_secret: None,
        }
    }

    pub fn with_client_secret(mut self, secret: Option<String>) -> Self {
        self.client_secret = secret.filter(|s| !s.trim().is_empty());
        self
    }

    /// Route a default vault to its own cloud history without changing the
    /// vault ID used for encryption or the local registry.
    pub fn with_default_lineage(mut self, lineage: Option<uuid::Uuid>) -> Self {
        self.default_lineage = lineage;
        self
    }

    fn scoped_drive_filename(&self, vault: &str) -> String {
        match (vault, self.default_lineage) {
            ("legacy-local", Some(id)) => format!("shellumi_default_{id}.json"),
            _ => drive_vault_filename(vault),
        }
    }

    pub fn transport(&self) -> &T {
        &self.transport
    }

    pub fn client_id(&self) -> &str {
        &self.client_id
    }

    pub fn exchange_code(
        &self,
        code: &str,
        code_verifier: &str,
        redirect_uri: &str,
        current_time: u64,
    ) -> Result<OAuthTokenBundle, SyncError> {
        let req = build_token_exchange_request_with_secret(
            &self.client_id,
            self.client_secret.as_deref(),
            code,
            code_verifier,
            redirect_uri,
        );
        let resp = self.transport.send(req)?;
        let mut bundle = parse_token_exchange_response(&resp, current_time)?;
        if bundle.client_id.is_none() {
            bundle.client_id = Some(self.client_id.clone());
        }
        Ok(bundle)
    }

    pub fn refresh_token(
        &self,
        token_bundle: &OAuthTokenBundle,
        current_time: u64,
    ) -> Result<OAuthTokenBundle, SyncError> {
        let Some(refresh_token) = &token_bundle.refresh_token else {
            return Err(SyncError::MissingAuthCode);
        };
        let req = build_token_refresh_request_with_secret(
            &self.client_id,
            self.client_secret.as_deref(),
            refresh_token,
        );
        let resp = self.transport.send(req)?;
        let mut bundle =
            parse_token_refresh_response(&resp, current_time, token_bundle.refresh_token.clone())?;
        if bundle.client_id.is_none() {
            bundle.client_id = token_bundle
                .client_id
                .clone()
                .or_else(|| Some(self.client_id.clone()));
        }
        Ok(bundle)
    }

    pub fn list_vault_files(
        &self,
        access_token: &str,
    ) -> Result<Vec<DriveFileMetadata>, SyncError> {
        let mut files = Vec::new();
        let mut page = None::<String>;
        let mut seen = std::collections::BTreeSet::new();
        loop {
            let mut request = build_list_appdata_files_request(access_token);
            request.url.push_str("&pageSize=1000");
            if let Some(token) = &page {
                request
                    .url
                    .push_str(&format!("&pageToken={}", url_encode(token)));
            }
            let response = self.transport.send(request)?;
            files.extend(parse_list_files_response(&response)?);
            #[derive(Deserialize)]
            struct Pagination {
                #[serde(rename = "nextPageToken")]
                next: Option<String>,
                #[serde(rename = "incompleteSearch", default)]
                incomplete: bool,
            }
            let pagination: Pagination = serde_json::from_slice(&response.body)
                .map_err(|e| SyncError::Deserialization(e.to_string()))?;
            if pagination.incomplete {
                return Err(SyncError::Api("Drive returned an incomplete history listing; retry without changing local state".into()));
            }
            match pagination.next {
                Some(token) if !token.is_empty() && seen.insert(token.clone()) => {
                    page = Some(token)
                }
                Some(_) => {
                    return Err(SyncError::Api(
                        "Drive history pagination did not advance".into(),
                    ))
                }
                None => break,
            }
        }
        Ok(files)
    }

    pub fn download_vault(
        &self,
        access_token: &str,
        file_id: &str,
    ) -> Result<SyncVault, SyncError> {
        let req = build_download_file_request(access_token, file_id);
        let resp = self.transport.send(req)?;
        let bytes = parse_download_file_response(&resp)?;
        let json = std::str::from_utf8(&bytes)
            .map_err(|e| SyncError::Deserialization(format!("invalid UTF-8 in vault file: {e}")))?;
        SyncVault::from_json(json)
    }

    pub fn upload_vault(
        &self,
        access_token: &str,
        vault: &SyncVault,
        boundary: &str,
    ) -> Result<DriveFileMetadata, SyncError> {
        let filename = drive_vault_filename(&vault.vault_id);
        self.upload_vault_with_filename(access_token, &filename, vault, boundary)
    }

    pub fn upload_vault_with_filename(
        &self,
        access_token: &str,
        filename: &str,
        vault: &SyncVault,
        boundary: &str,
    ) -> Result<DriveFileMetadata, SyncError> {
        vault.validate_drive_format()?;
        let json = vault.to_json()?;
        let req = build_multipart_upload_request(access_token, filename, json.as_bytes(), boundary);
        let resp = self.transport.send(req)?;
        parse_upload_file_response(&resp)
    }

    pub fn update_vault(
        &self,
        access_token: &str,
        file_id: &str,
        vault: &SyncVault,
    ) -> Result<(), SyncError> {
        vault.validate_drive_format()?;
        let json = vault.to_json()?;
        let req = build_update_file_request(access_token, file_id, json.as_bytes());
        let resp = self.transport.send(req)?;
        if resp.status_code != 200 {
            return Err(SyncError::Http(
                resp.status_code,
                resp.body_str().unwrap_or("update vault failed").to_string(),
            ));
        }
        Ok(())
    }

    pub fn delete_file(&self, access_token: &str, file_id: &str) -> Result<(), SyncError> {
        let req = build_delete_file_request(access_token, file_id);
        let resp = self.transport.send(req)?;
        if resp.status_code != 200 && resp.status_code != 204 {
            return Err(SyncError::Http(
                resp.status_code,
                resp.body_str().unwrap_or("delete file failed").to_string(),
            ));
        }
        Ok(())
    }

    /// Discovers available cloud vaults in the Google Drive AppData folder without exposing encrypted contents.
    pub fn discover_cloud_vaults(
        &self,
        access_token: &str,
    ) -> Result<Vec<crate::setup::CloudVaultSummary>, SyncError> {
        let files = self.list_vault_files(access_token)?;
        let mut summaries = Vec::new();
        let mut seen_vaults = std::collections::BTreeSet::new();

        // Files are list metadata only; never use it to authorize restore.
        // Keep separate entries for separate default-vault histories.
        let mut files = files;
        files.sort_by_key(|file| std::cmp::Reverse(file.modified_time.clone()));
        for file in &files {
            let lineage = file
                .name
                .strip_prefix("shellumi_default_")
                .and_then(|value| value.strip_suffix(".json"))
                .and_then(|value| uuid::Uuid::parse_str(value).ok())
                .filter(|id| format!("shellumi_default_{id}.json") == file.name);
            let (vault_id, is_default) = if lineage.is_some()
                || file.name == DRIVE_LEGACY_APPDATA_FILENAME
                || file.name == "shellumi_vault_legacy-local.json"
            {
                ("legacy-local".to_string(), true)
            } else if let Some(stripped) = file
                .name
                .strip_prefix("shellumi_vault_")
                .and_then(|name| name.strip_suffix(".json"))
                .filter(|name| {
                    !name.is_empty()
                        && name.len() <= 160
                        && name
                            .bytes()
                            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_'))
                })
            {
                (stripped.to_string(), false)
            } else {
                continue;
            };

            if !seen_vaults.insert((vault_id.clone(), lineage)) {
                continue;
            }
            // Retain a visible entry for an unreadable backup. An unreadable
            // file is not evidence that the account has no backups.
            let metadata = match self.download_vault(access_token, &file.id) {
                Ok(snapshot) if snapshot.vault_id == vault_id => Some(snapshot),
                Ok(_) => None,
                Err(error) => {
                    tracing::debug!(vault_id = %vault_id, reason = ?std::mem::discriminant(&error), "Could not inspect Drive backup metadata");
                    None
                }
            };
            summaries.push(crate::setup::CloudVaultSummary {
                id: vault_id.clone(),
                name: if is_default {
                    "Default Vault".into()
                } else {
                    format!("Vault {vault_id}")
                },
                default_lineage: lineage,
                updated_at: metadata.as_ref().map_or(0, |snapshot| snapshot.updated_at),
                record_count: metadata
                    .as_ref()
                    .map_or(0, |snapshot| snapshot.records.len()),
                has_key_envelope: metadata
                    .as_ref()
                    .is_some_and(|snapshot| snapshot.key_envelope.is_some()),
                is_default,
            });
        }

        // Sort so that the default vault appears first, followed by others alphabetically
        summaries.sort_by(|a, b| {
            b.is_default
                .cmp(&a.is_default)
                .then_with(|| a.name.cmp(&b.name))
        });

        Ok(summaries)
    }
}

/// Orchestrates an end-to-end cloud vault synchronization cycle against Google Drive Application Data folder.
pub fn execute_cloud_vault_sync<T: HttpTransport>(
    client: &GoogleDriveSyncClient<T>,
    access_token: &str,
    local_vault: &SyncVault,
    passphrase: &str,
    resolutions: Option<&[ConflictResolutionChoice]>,
) -> Result<SyncCycleResult, SyncError> {
    tracing::debug!(vault_id=%local_vault.vault_id, "Starting authenticated cloud synchronization");
    cloud::execute(client, access_token, local_vault, passphrase, resolutions)
        .inspect_err(|_| tracing::warn!(vault_id=%local_vault.vault_id, "Cloud synchronization failed; local recovery state retained"))
}

/// Run automatic Drive sync with a read-only prepublication validator.
/// A rejected candidate performs no upload. The validator is not called for
/// no-op, unapplied conflict, or download-only sync results.
pub fn execute_cloud_vault_sync_checked<T: HttpTransport>(
    client: &GoogleDriveSyncClient<T>,
    token: &str,
    local: &SyncVault,
    pass: &str,
    validate_candidate: impl FnOnce(&SyncVault) -> Result<(), SyncError>,
) -> Result<SyncCycleResult, SyncError> {
    cloud::execute_bound_checked(client, token, local, pass, None, None, validate_candidate)
        .inspect_err(|_| tracing::warn!(vault_id=%local.vault_id, "Validated cloud synchronization did not complete"))
}

/// Resolve exactly the conflict branches shown to the user; stale views fail closed.
pub fn execute_cloud_vault_sync_bound<T: HttpTransport>(
    client: &GoogleDriveSyncClient<T>,
    token: &str,
    local: &SyncVault,
    pass: &str,
    resolution: &CloudConflictResolution,
) -> Result<SyncCycleResult, SyncError> {
    cloud::execute_bound(
        client,
        token,
        local,
        pass,
        Some(&resolution.choices),
        Some(&resolution.context),
    ).inspect_err(|_| tracing::warn!(vault_id=%local.vault_id, "Reviewed cloud conflict resolution failed; refresh required"))
}

/// Apply a reviewed conflict decision with the same read-only publish
/// validation used by automatic sync. The reviewed branches still have to match.
pub fn execute_cloud_vault_sync_bound_checked<T: HttpTransport>(
    client: &GoogleDriveSyncClient<T>,
    token: &str,
    local: &SyncVault,
    pass: &str,
    resolution: &CloudConflictResolution,
    validate_candidate: impl FnOnce(&SyncVault) -> Result<(), SyncError>,
) -> Result<SyncCycleResult, SyncError> {
    cloud::execute_bound_checked(
        client,
        token,
        local,
        pass,
        Some(&resolution.choices),
        Some(&resolution.context),
        validate_candidate,
    )
    .inspect_err(|_| tracing::warn!(vault_id=%local.vault_id, "Validated conflict resolution did not complete"))
}

#[cfg(test)]
mod tests;
