# Credential Storage & Secret Hygiene

[Docs Home](../README.md) / [Security](README.md) / Credential Storage

---

- **OS Credential Stores:** Shellumi integrates with macOS Keychain (`security-framework`), Windows Credential Manager (native Win32 generic credentials), and Linux Secret Service (`secret-tool`), plus an opt-in `EncryptedFileCredentialStore` fallback (AES-256-GCM + PBKDF2-HMAC-SHA256 at `SHELLUMI_VAULT_PATH`, default `Shellumi/credentials.enc`) paired via `DaemonWithFallbackStore` when `SHELLUMI_CREDENTIAL_VAULT_PASSPHRASE` (>= 12 chars) is set. `SHELLUMI_CREDENTIAL_STORE=ephemeral` selects non-durable in-memory storage.
- **Vault-Scoped Ownership:** Every secret reference (`keychain://...`) is validated by `VaultCredentialStore::validate_reference()` before reading, replacing, or deleting credentials.
- **No Plaintext Persistence or Logging:** Passwords, passphrases, and private keys are never stored in `*.preferences.json`, `SyncHostPayload`, `SyncIdentityPayload`, or logs (`Redacted<T>` / `redact_sensitive` per [Logging Guidelines](../development/logging.md)).
- **Memory Zeroization:** Sensitive secret buffers and invitation tokens implement `Zeroize` / `ZeroizeOnDrop` where supported by the Rust toolchain.
- **Crash-Safe Replacement & Cleanup:** Secret updates and deletions are journaled in `credential_operations` (Schema 31) and reconciled on vault load.

## Inline identity creation

Only an explicit host **Save as Identity** requests a password comparison. The background lookup compares passwords only for matching usernames in the active encrypted vault. It does not request legacy OS login credentials.

## Host passwords in the active personal vault

New direct SSH, Mosh, RDP, VNC, and WinRM passwords and reusable Password identities in the supported personal vault are encrypted with its data encryption key and scoped to that vault and record. A changed target requires replacing or removing a direct password. Shellumi does not reuse passwords from an unrelated identity after authentication fails.

Prior OS-stored host passwords are not read or migrated on connection. Re-enter a password and save it to the vault or choose **Ask on Connect**. Legacy OS entries are not automatically deleted. Vault unlock and SSH key passphrases are separate from login credentials.

Google Drive sync is enabled per personal vault. The normal sync now sends the encrypted password records with the rest of the supported vault inventory, without a separate password setting. Unlock the vault to sync it. Older clients that cannot read the current encrypted snapshot format fail closed rather than overwriting it. Shellumi Server uses its separate authorized shared-vault format and does not publish those vaults through Google Drive.

## Experimental credential recovery format (backend only)

A separate authenticated inventory can preserve direct SSH/RDP/VNC passwords and saved Password identities for an encrypted personal vault. The inventory and each password are encrypted under its original vault data encryption key (DEK); restoring requires that recovered key and an empty matching vault. Restores seal direct host passwords and Password identities into the destination vault, including records written by older releases. They never create OS credential entries. OpenSSH AskPass accepts the exact password prompt for the selected destination using a short-lived in-memory handoff; it never grants a host-key confirmation. New devices still need to verify their SSH host keys. Direct SSH passwords must fit a single AskPass line. The source credential store is neither modified nor scanned. External private-key and certificate paths, unsupported credential types, and unresolved or foreign references are rejected rather than read or silently omitted.

This format is not published by Google Drive, is not available in the desktop backup picker, and is not sent to Shellumi Server. Before Drive rollout, bind the typed credential payload to the authenticated revision, gate publication and restore on protocol capability, and demonstrate that older clients cannot replace the newer revision. Restore should provision a matching DEK before importing the inventory. Server sharing needs a separate scoped membership, epoch and device authorization path; this local format does not authorize access to other vaults.

An ordinary restore failure rolls back database changes. Restored passwords become usable only after the database transaction commits.

## Windows credential backend transition

The Windows backend now calls `CredWriteW`, `CredReadW`, `CredDeleteW`, and `CredFree` directly. It does not launch PowerShell or require elevation. Service/account identifiers map to separate SHA-256 components of a stable target; credential references and vault scope validation do not change. Native health checks perform an isolated write/read/update/delete round trip. The Windows generic credential blob limit is 2,560 bytes; larger values return an explicit error (or use the already explicitly configured encrypted fallback). Old WinRT PasswordVault entries are not automatically imported or removed. If an earlier build successfully saved a credential there, preserve the original database and recovery material and re-enter or recover that secret before relying on the new backend. Never erase a vault to work around an inaccessible credential. Native interactive migration acceptance remains required.

## Fenced Shellumi Server credential groundwork

The Desktop fenced-vault access adapter verifies the registered server instance and database
binding, live account membership, the active device's account ownership and agreement key,
and exactly one valid key envelope for the current vault epoch. It unwraps this key in
memory for that operation; neither the local vault password nor a previous device or epoch
is substituted.

The experimental host-password codec binds an explicitly supplied password to the stable host
ID, protocol, endpoint, username, Windows domain when applicable, vault, and epoch. It keeps
endpoint and account fields out of public associated data. Only an editor or higher can seal
a replacement; an authorized viewer with that vault's current key can open it. SSH private
keys, key paths, passphrases, and OS credential references are not inputs to the codec.
The fenced editor uses this adapter only for passwords intentionally saved to the shared vault.
Revocation blocks future key access; it cannot retract a password a member has already used
or copied. Rotate the actual remote login when access to a shared password must be withdrawn.

Fenced Server inventory draft: the staging cache stores authenticated ciphertext with a vault- and epoch-scoped cursor. The host and Password identity formats have no local credential references or key paths; passwords and connection metadata are not exposed in the relay's outer envelope. The cache is not an automatic source for a live connection. Unknown formats, a different epoch, and dangling credential deletions stop the staging transaction.

The shared remote-desktop resolver rechecks vault membership and device authority before returning a one-use grant for the verified endpoint and account. A stale inventory cannot issue a new grant. The projection only opens authenticated metadata and does not return a password; local credentials are not used as a fallback. The resolver drives the shared RDP draft only; ordinary saved-host credentials are unchanged.

Shared RDP uses a separate one-attempt TLS path. It verifies the certificate chain, hostname, and handshake signatures on the same connection that carries NLA, using the operating system's trusted roots. It does not reuse the legacy IronRDP verifier, which cannot authenticate a peer for this feature. Reconnect requests must reauthorize through the shared inventory worker, and a vault switch or lock cancels shared sessions. Workers receive the password after authorization; GPUI does not accept or retain it. VNC and SSH do not consume shared-vault passwords in this draft.

First-device setup generates a Server DEK independently of the local cache
key. Only the device-wrapped DEK and its signature are kept in the protected
local journal or sent to the Server. Setup requires matching current owner
authority and signing/agreement keys, and the exact remote envelope must be
read back and opened on the same device. HTTPS account and device credentials
remain subject to the existing OS credential-store policy. Do not interpret
a staged vault as provisioned before successful readback.

## Encrypted personal Drive credential recovery

The staged first-publication adapter uses the original personal vault password and an independently trusted publication ID. The Drive listing alone is not proof of freshness. The signed snapshot covers the wrapped vault key, encrypted credential inventory and independently encrypted stable links. No unwrapped key, password, device-local path, old Keychain reference, OAuth token, or device login secret is written to Drive. Tests use synthetic data; ordinary Drive sync does not use this format.

The explicit desktop credential-backup action uploads to the isolated recovery namespace and verifies the exact bytes by read-back. The code identifies an immutable publication; it does not decrypt it. A separate backup password wraps the original local DEK, becoming the unlock password on restore. No legacy client treats a credential backup as a normal sync revision. Setup validates the exact file before destination creation and does not replace an existing vault. A failed installation removes freshly staged credential references on a best-effort basis; the database, manifest, and OS credential store do not yet share a crash-atomic journal.

### Review of device-local SSH keys

OpenSSH discovery is read-only. Keychain shows the filename and public SHA-256 fingerprint, and an identity is registered only on explicit **Use on this device**. The private key remains in its original OS file; the ignored-fingerprint list is device-local and contains no private keys or paths. No discovery choice enables portable credential backup or sharing for private keys.

## Imported personal SSH keys

A user-approved import stores the original OpenSSH software key inside a
vault-authenticated encrypted envelope, whether or not the source has a passphrase. The envelope is bound
to the vault, immutable identity UUID and reviewed public fingerprint. The
private key's original path is not copied into the vault or credential backup.
Personal Google Drive sync and the separate encrypted credential backup
carry the existing key envelope without re-encrypting unchanged credentials.
The authenticated Drive v5 format binds the key to the same vault and
identity on restore. Older clients reject v5 rather than stripping keys.
Plain inventory and Shellumi Server linking remain blocked for these records.
Update every client before syncing a Default Vault that contains a vault SSH key.

Changing storage is explicit and transactional: the original file is never
modified, and an existing vault envelope is removed only after a matching
local key is verified. Both operations keep the identity's stable ID. Existing
backup copies are unchanged. File mode does not copy the private key into any
sync payload.

Direct desktop SSH verifies the endpoint before launching with only the imported
identity and strict known-host checking. [OpenSSH's configuration isolation](https://man.openbsd.org/ssh.1)
keeps user-configured alternate routes, key sources and multiplexing out of
this connection. It reads a temporary copy that is always passphrase-encrypted.
For a key without a source passphrase, Shellumi encrypts the copy in memory
with a random per-launch passphrase and supplies that passphrase only to the
exact staged-file OpenSSH prompt through an expiring one-use local handoff.
The passphrase is not saved, logged, or passed as a command argument or
environment value. The original file is never modified.
Unix permissions are checked before writing. On Windows the application applies
and verifies the current user's protected DACL at creation using
[Win32 file security](https://learn.microsoft.com/en-us/windows/win32/fileio/file-security-and-access-rights);
filesystems that cannot enforce it are rejected. The session removes the copy
when it ends or is canceled. Abrupt application termination can leave an
owner-private, still-encrypted copy in the operating system's temporary folder.

An existing user passphrase is entered into OpenSSH's non-echo local prompt,
not persisted or passed through environment variables, arguments or AskPass.
Shellumi disables recording, multiplayer and broadcast input on the protected
session and does not send snippets or start monitoring. A local owner with filesystem or
process access is outside this app-level isolation boundary. Native interactive
acceptance, especially Windows prompt behavior, is not established by Linux
loopback tests.


### FIDO2 OpenSSH handles

The Keychain enrollment screen delegates to the installed OpenSSH internal FIDO provider. The signing secret remains on the authenticator, while the OpenSSH handle stays in the local file chosen in its prompt. Enrollment is not recorded or shared and does not feed the PIN into command arguments, a Shellumi credential store, or application logs. A linked handle is a device-local identity reference, not a portable vault key; authenticating with it does not bypass verification of the server's host key.

### JumpServer import

Asset and account inventory reads are metadata-only. An operator can enter
a password or explicitly request the password of a selected account. JumpServer
enforces its account-secret permissions and optional OTP confirmation. Password sign-in and its optional OTP use verified HTTPS only; no redirects, proxies, or persistence. The transient sign-in cookie is not reused to confirm access to asset passwords. HTTPS
verification is required for password retrieval and OTP submission even if an
operator disabled TLS verification for the initial inventory read. The REST
token, login password, OTP and session cookies are not written to the vault, Keychain or
logs. Passwords that are deliberately imported are sealed as existing
vault host/identity password records in the same transaction as the profiles.
An imported password is an independent copy; it does not inherit JumpServer
rotation, ACLs or connection auditing.

### Background port forwards

Background SSH forwarding does not disable host-key checks. The worker uses a single credential handoff scoped to the resolved gateway and does not put passwords or keys in command arguments. The dedicated connection does not use ambient OpenSSH config forwarding or agent forwarding. Tunnel logs contain fixed lifecycle messages only; they never contain raw OpenSSH output, secrets, or data sent over a forwarded connection.

## Live cloud discovery credentials

The live cloud inventory core accepts borrowed, non-serializable credentials
for one read. Desktop Cloud Providers clears secret fields when it starts
the request and does not create saved provider credentials. AWS signs the requests and Azure and DigitalOcean use bearer
credentials only at their intended provider. TLS verification is mandatory;
redirects and ambient proxies are disabled. Page links must stay on the same
HTTPS origin and inventory route. Cloud credentials are never copied into guest
records or written to the vault by discovery. Errors and logs omit headers,
URLs, raw provider replies, tokens and secrets. An Azure service principal
should have only the inventory read actions required at the requested scope.
