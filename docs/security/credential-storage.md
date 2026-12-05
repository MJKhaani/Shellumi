# Credential Storage & Secret Hygiene

[Docs Home](../README.md) / [Security](README.md) / Credential Storage

---

- **OS Credential Stores:** Shellumi integrates with macOS Keychain (`security-framework`), Windows Credential Manager (native Win32 generic credentials), and Linux Secret Service (`secret-tool`), plus an opt-in `EncryptedFileCredentialStore` fallback (AES-256-GCM + PBKDF2-HMAC-SHA256 at `SHELLUMI_VAULT_PATH`, default `Shellumi/credentials.enc`) paired via `DaemonWithFallbackStore` when `SHELLUMI_CREDENTIAL_VAULT_PASSPHRASE` (>= 12 chars) is set. `SHELLUMI_CREDENTIAL_STORE=ephemeral` selects non-durable in-memory storage.
- **Vault-Scoped Ownership:** Every secret reference (`keychain://...`) is validated by `VaultCredentialStore::validate_reference()` before reading, replacing, or deleting credentials.
- **No Plaintext Persistence or Logging:** Passwords, passphrases, and private keys are never stored in `*.preferences.json`, `SyncHostPayload`, `SyncIdentityPayload`, or logs (`Redacted<T>` / `redact_sensitive` per [Logging Guidelines](../development/logging.md)).
- **Memory Zeroization:** Sensitive secret buffers and invitation tokens implement `Zeroize` / `ZeroizeOnDrop` where supported by the Rust toolchain.
- **Crash-Safe Replacement & Cleanup:** Secret updates and deletions are journaled in `credential_operations` (Schema 31) and reconciled on vault load.

## Inline identity creation

Only an explicit host **Save as Identity** requests a password comparison. The background lookup reads only eligible identities with the same username in the active vault and resolves their device-local secret references through that vault’s credential store. Passwords are compared without trimming and never logged or placed in sync metadata. A keychain access error stops the save rather than treating an unreadable secret as a mismatch. The Group Inspector uses the same journaled credential creation path as Keychain.

## Windows credential backend transition

The Windows backend now calls `CredWriteW`, `CredReadW`, `CredDeleteW`, and `CredFree` directly. It does not launch PowerShell or require elevation. Service/account identifiers map to separate SHA-256 components of a stable target; credential references and vault scope validation do not change. Native health checks perform an isolated write/read/update/delete round trip. The Windows generic credential blob limit is 2,560 bytes; larger values return an explicit error (or use the already explicitly configured encrypted fallback). Old WinRT PasswordVault entries are not automatically imported or removed. If an earlier build successfully saved a credential there, preserve the original database and recovery material and re-enter or recover that secret before relying on the new backend. Never erase a vault to work around an inaccessible credential. Native interactive migration acceptance remains required.
