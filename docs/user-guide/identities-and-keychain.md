# <img src="../../resources/icon_pack/icons/48/regular/keychain.png" width="24" height="24" alt="Keychain"> Identities & Keychain

[Docs Home](../README.md) / [User Guide](README.md) / Identities & Keychain

---

The Shellumi **Keychain** view lists reusable identities in the active vault. It is not your OS Keychain. Login passwords belong in the encrypted vault; **Ask on Connect** does not save a password.

## Credential Modes & Semantics

1. **Reusable Identity (Independent or Inline):**
   - Create independently in **Keychain**, while adding a host (**Enter Credentials → Save as Identity**), or from either compatible identity slot in the Group Inspector. The Group Inspector creates and selects the identity before the group is saved.
   - For a host password, explicit **Save as Identity** checks compatible password identities for that username in the active vault and reuses an exact match, including password whitespace. It never reads other vaults or checks credentials while you type.
   - Reference the same identity across multiple hosts and groups without duplicating secrets.
2. **Save for This Host (Host-Specific):**
   - Saves a host-bound password in the same encrypted vault, without creating a reusable identity. Standard Drive sync includes it when enabled.
3. **Ask on Connect / Session Only:**
   - Prompts interactively when connecting and keeps no secret persisted on disk.
4. **Group Inheritance:**
   - Hosts with no explicit identity or host-specific credential can inherit their parent group's identity.

---

## Supported Authentication & Key Management

- **Password Authentication:** Username and encrypted password in the selected vault.
- **Private Keys & Passphrases:** OpenSSH-compatible Ed25519, ECDSA, and RSA-SHA2 keys, with optional encrypted key passphrase.
- **SSH Certificates:** Associate OpenSSH certificates (`--cert-path`) with an identity (`OpenSshCertificate`).
- **SSH Agent Integration:** Uses Unix `ssh-agent` (`SSH_AUTH_SOCK`) or compatible Windows SSH agents. Agent forwarding is **never** enabled silently and displays a security warning.
- **Key Generation:** Generate Ed25519 keypairs via the Keychain view or `shellumi-cli keygen [--comment <comment>]`.

### Leave the identity editor

Use **Back** or **Cancel** to leave New Identity. Closing an untouched form
does not ask for confirmation. If you changed a field or picked a different
credential type, Shellumi asks whether to discard the draft. Moving focus or
showing a hidden password does not count as an edit.

### Choose a private key file

In **Keychain → New identity**, select **SSH key**, then choose the **folder icon**
at the right end of the private-key field or enter the path manually. The folder action is also
available when entering an SSH key for a Host or creating an SSH identity
in the Group Inspector. Choosing a file sets the draft path only; it does
not copy the key, change its permissions, or save the draft.

### Review detected SSH keys

When Keychain finds supported files under `~/.ssh`, expand **Review new SSH keys** and compare the filenames and public fingerprints. **Use on this device** links the file without changing it or copying its private contents. **Ignore** suppresses the fingerprint on this installation. Already linked identities are not changed. Agent-only keys can still be used with an SSH Agent identity; the app does not import them or hardware-backed private material. Local links are not portable private keys. **Import into vault** is available for eligible protected keys, subject to the restrictions below.

### Editing Existing Credentials: Keep, Replace, and Remove

When editing a host or identity that already has a stored secret:
- **Keep:** Retains the existing credential reference unchanged (masked in the UI).
- **Replace:** Stages a new secret via the crash-safe `credential_operations` journal and cleans up the previous reference after commit.
- **Remove:** Clears the credential reference and schedules journaled deletion of the orphaned OS secret.
- **Visibility Toggle:** Use the masked-field eye toggle in the Inspector to temporarily reveal a typed password/passphrase locally before saving.

---

## Hardware Security: Available vs. Planned

- **Available Now:** Software Ed25519/ECDSA/RSA keys, OpenSSH certificates, OS SSH agent forwarding (explicit opt-in), and OS credential stores.
- **Experimental desktop FIDO2 (`REQ-CERT-002`):** Open **Keychain → Generate FIDO2 SSH key**, plug in your authenticator, then choose **Generate ECDSA-SK** (widest authenticator support) or **Generate Ed25519-SK**. Complete OpenSSH’s local touch and any PIN/passphrase prompts. Closing the generation tab or locking or switching its vault cancels a running process; unfinished enrollment stops after three minutes. Use a new filename if OpenSSH asks about an existing key.
- Shellumi launches the `ssh-keygen` available to the desktop app with OpenSSH’s internal authenticator provider and does not generate a software fallback. Both `ssh-keygen` and the `ssh` client available to Shellumi must come from a FIDO-capable OpenSSH installation; some system builds, including some macOS installations, have no usable built-in provider. No app-level device enumeration or hardware acceptance is claimed.
- After success, add only the public `.pub` key to the intended SSH account. Close the tab and use **Review new SSH keys → Use on this device** if you saved to `~/.ssh`, or choose the **SSH key** file without `.pub` in a new identity. Choose that identity on a saved SSH host. Leave the identity’s saved passphrase field empty so OpenSSH can prompt locally for any authenticator PIN or handle passphrase. Do not record keystrokes during sign-in. The non-resident OpenSSH key file is a device-local handle; the signing secret stays in the authenticator. Shellumi does not copy or portably back up the handle. Server host-key verification still applies.
- **Planned:** Native biometric vault unlock on desktop (Touch ID / Windows Hello) and passkey-based certificate issuance (`REQ-CERT-003`).

---

## Cross-Device Availability & Native Credential Stores

- Device-local OS credentials are separate from vault login passwords. Use the OS credential store to remember vault unlock material; legacy OS login passwords are not reused or migrated:
  - **macOS:** Keychain (`MacOsKeychainStore`) — verified on macOS.
  - **Windows:** Credential Manager (`PasswordVault`) — `NOT TESTED` interactively (`PLAT-001`).
  - **Linux:** Secret Service (`secret-tool` / D-Bus) — `NOT TESTED` interactively (`PLAT-002`).
  - **Encrypted File Fallback (`DaemonWithFallbackStore`):** When `SHELLUMI_CREDENTIAL_VAULT_PASSPHRASE` (at least 12 characters) is set alongside an absolute `SHELLUMI_VAULT_PATH` (default `<base>/Shellumi/credentials.enc`), Shellumi pairs the native backend with `EncryptedFileCredentialStore`. (Note: `SHELLUMI_CREDENTIAL_STORE=ephemeral` selects a non-durable in-memory store.)
- Incremental server sync strips device-local secret refs (`host_secret_ref`, `host_passphrase_ref`, `host_key_path`) so secrets never leak unencrypted across devices. On a new device, re-bind local credentials or use a host-assigned secret stored in your encrypted vault where configured. See [`SYNC-003`](../project/known-issues.md#sync-003--identity-deletion-can-unintentionally-change-effective-authentication) and [`SYNC-005`](../project/known-issues.md#sync-005--incoming-synchronization-bypasses-journaled-cleanup-of-incompatible-credentials).

## Troubleshooting

- **Linux `secret-tool` Missing or No D-Bus Keyring:** Install `libsecret-tools` (`secret-tool`) and ensure GNOME Keyring or KWallet Secret Service is unlocked, or set `SHELLUMI_CREDENTIAL_VAULT_PASSPHRASE` (>= 12 chars) to enable the `EncryptedFileCredentialStore` fallback at `SHELLUMI_VAULT_PATH` (default `~/.local/share/Shellumi/credentials.enc`).
- **CLI Status Check:** Run `shellumi-cli keychain status --json` or `shellumi-cli doctor` to inspect active credential-store availability.

## Import a discovered SSH key into the personal vault

When creating an **SSH key** identity, choose **File** or **Vault** under
**Store private key in**. **File** is the default. It links your existing private
key file without copying its contents into the vault or sending them to sync.
**Vault** copies a supported key into the encrypted Default Personal vault.
It syncs with that vault when Google Drive is enabled, including automatic sync.
File keys remain device-local. Shellumi Server sharing does not carry vault SSH keys.

Identity cards and the list show the key's storage type. Open the identity and
use **Change key storage** in its details. Choose **Convert to Vault key** for a
linked File key, or **Link to key file** for a Vault key. This preserves the
identity and its host and group links. File → Vault leaves the source file
untouched. Vault → File requires an existing copy of the same key and removes the copy in the
current vault only after the fingerprint is verified. It does not change older
backups or create a plaintext private key file. An original key passphrase is
not transferred between the local OS credential store and the vault.

In **Keychain → Review new SSH keys** or **Keychain → New identity → SSH key → Choose a detected SSH key**, **Use on this device** links the source
file without copying it. The detected-key action stays visible in the SSH key
form but is unavailable after you enter form values, or when there are no
unreviewed keys. The detected-key picker creates an identity with the key filename and your device login; fill in the form manually if you want your own name or username. Use **Ignore** to stop Shellumi suggesting that fingerprint on this device. **Import into vault** is a separate choice for
supported OpenSSH Ed25519 or RSA software keys, with or without a file passphrase. It leaves
the original file untouched. Imported identities are available for direct saved
SSH hosts in the encrypted Default Personal vault.

To use the key on another device, update Shellumi there and restore or sync
the same Google Drive vault. A manual encrypted credential backup is also
available. An original file passphrase is never synced; enter it when
OpenSSH prompts. Server host-key verification still applies.

Connect in a new direct SSH tab. If the key has a passphrase, enter it at the local
OpenSSH prompt. The app does not inherit custom OpenSSH routes for these keys.
Recording, collaboration, broadcast input, snippets and monitoring are disabled in this tab. SSH jump
hosts, workspaces, SFTP, Mosh and tunnels do not yet support imported keys.
Team vaults, hardware-backed keys, and legacy PEM or PuTTY files
are not supported by this import action.
