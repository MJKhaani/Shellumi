# Credential Storage & Secret Hygiene

[Docs Home](../README.md) / [Security](README.md) / Credential Storage

---

- **OS Credential Stores:** Shellumi integrates with macOS Keychain (`security-framework`), Windows Credential Manager (native Win32 generic credentials), and Linux Secret Service (`secret-tool`), plus an opt-in `EncryptedFileCredentialStore` fallback (AES-256-GCM + PBKDF2-HMAC-SHA256 at `SHELLUMI_VAULT_PATH`, default `Shellumi/credentials.enc`) paired via `DaemonWithFallbackStore` when `SHELLUMI_CREDENTIAL_VAULT_PASSPHRASE` (>= 12 chars) is set. `SHELLUMI_CREDENTIAL_STORE=ephemeral` selects non-durable in-memory storage.
- **Vault-Scoped Ownership:** Every secret reference (`keychain://...`) is validated by `VaultCredentialStore::validate_reference()` before reading, replacing, or deleting credentials.
- **No Plaintext Persistence or Logging:** Passwords, passphrases, and private keys are never stored in `*.preferences.json`, `SyncHostPayload`, `SyncIdentityPayload`, or logs (`Redacted<T>` / `redact_sensitive` per [Logging Guidelines](../development/logging.md)).
- **Memory Zeroization:** Sensitive secret buffers and invitation tokens implement `Zeroize` / `ZeroizeOnDrop` where supported by the Rust toolchain.
- **Crash-Safe Replacement & Cleanup:** Secret updates and deletions are journaled in `credential_operations` (Schema 31) and reconciled on vault load.

## Experimental local RDP and VNC passwords

The Host Inspector offers **Save in Vault (Local Only)** for RDP/VNC in the encrypted, unsynced default personal vault. Schema 36 stores only an AES-256-GCM envelope bound to the vault, stable host ID, protocol, destination, username and RDP domain. The saved password is resolved by the Remote Desktop connection worker after vault unlock; it is not included in logs, portable metadata, or sync records. A changed target requires replacing or removing its password. Authentication failures do not fall back to an unrelated identity.

Existing Keychain-backed passwords still work. To switch storage, explicitly select the vault option and re-enter the password. The old Keychain entry is not automatically deleted. Google Drive consent, server binding, and legacy snapshot import/export are blocked while these records are present to prevent silent password loss or sharing. The local-only choice is never made automatically. SSH/SFTP, reusable identities, team vaults, and cross-device password sync retain their existing behavior.

## Experimental credential recovery format (backend only)

A separate authenticated inventory can preserve direct SSH/RDP/VNC passwords and saved Password identities for an encrypted personal vault. The inventory and each password are encrypted under its original vault data encryption key (DEK); restoring requires that recovered key and an empty matching vault. Direct RDP/VNC passwords restore to the encrypted vault. A direct SSH password or Password identity receives a fresh vault-scoped OS credential reference on the receiving device for the existing connection path, never the source reference. OpenSSH AskPass receives only that reference, accepts the exact password prompt for the selected destination, and never grants a host-key confirmation. New devices still need to verify their SSH host keys. Direct SSH passwords must fit a single AskPass line. The source credential store is neither modified nor scanned. External private-key and certificate paths, unsupported credential types, and unresolved or foreign references are rejected rather than read or silently omitted.

This format is not published by Google Drive, is not available in the desktop backup picker, and is not sent to Shellumi Server. Before Drive rollout, bind the typed credential payload to the authenticated revision, gate publication and restore on protocol capability, and demonstrate that older clients cannot replace the newer revision. Restore should provision a matching DEK before importing the inventory. Server sharing needs a separate scoped membership, epoch and device authorization path; this local format does not authorize access to other vaults.

An ordinary restore failure rolls back database changes and cleans up staged destination credential references. An interruption between staging an OS-backed password and committing its restored inventory can leave an unreferenced entry in the destination credential store; no secret is usable through a restored host until the database transaction commits.

## Windows credential backend transition

The Windows backend now calls `CredWriteW`, `CredReadW`, `CredDeleteW`, and `CredFree` directly. It does not launch PowerShell or require elevation. Service/account identifiers map to separate SHA-256 components of a stable target; credential references and vault scope validation do not change. Native health checks perform an isolated write/read/update/delete round trip. The Windows generic credential blob limit is 2,560 bytes; larger values return an explicit error (or use the already explicitly configured encrypted fallback). Old WinRT PasswordVault entries are not automatically imported or removed. If an earlier build successfully saved a credential there, preserve the original database and recovery material and re-enter or recover that secret before relying on the new backend. Never erase a vault to work around an inaccessible credential. Native interactive migration acceptance remains required.

### Staged Drive recovery (development only)

The staged first-publication adapter uses the original personal vault password and an independently trusted publication ID. The Drive listing alone is not proof of freshness. The signed snapshot covers the wrapped vault key, encrypted credential inventory and independently encrypted stable links. No unwrapped key, password, device-local path, old Keychain reference, OAuth token, or device login secret is written to Drive. Tests use synthetic data; ordinary Drive sync does not use this format.

The explicit desktop credential-backup action uploads to the isolated recovery namespace and verifies the exact bytes by read-back. The code identifies an immutable publication; it does not decrypt it. A separate backup password wraps the original local DEK, becoming the unlock password on restore. No legacy client treats a credential backup as a normal sync revision. Setup validates the exact file before destination creation and does not replace an existing vault. A failed installation removes freshly staged credential references on a best-effort basis; the database, manifest, and OS credential store do not yet share a crash-atomic journal.
