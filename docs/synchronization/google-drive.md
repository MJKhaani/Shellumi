# <img src="../../resources/icon_pack/icons/48/regular/google_drive.png" width="24" height="24" alt="Google Drive"> Google Drive Synchronization

## First-run recovery

**Check Google Drive** runs before the wizard creates a vault. The backup list is read-only and shows independent default-vault histories separately. Restore uses the selected backup’s existing vault password. The decrypted inventory is written only into a staged encrypted database, then reopened before the vault is activated. Supported older snapshots can be published as a new, authenticated revision after successful restore; the old revisions are retained. If the cloud head changes, the wizard leaves the verified local restore in place and asks you to retry through normal sync.

**Start fresh and keep backups** creates a new local default vault. Any later Drive synchronization uses an independent cloud history, not the existing default-vault backup. Existing installs keep their original history; older clients may not list the new separate histories.


[Docs Home](../README.md) / [Synchronization](README.md) / Google Drive Sync

---

Shellumi's optional Google Drive integration synchronizes personal vaults end-to-end encrypted inside the restricted `https://www.googleapis.com/auth/drive.appdata` folder. Google never receives **plaintext** vault records, plaintext DEKs, or plaintext passwords.

> [!IMPORTANT]
> **Encryption vs. Device-Local Metadata (`SYNC-004`, `SYNC-005`):**
> Each personal vault has one Drive sync setting. It includes saved passwords and, for the Default Personal vault, private SSH keys explicitly stored as Vault. File-linked keys remain device-local. There is no separate password-sync switch. The default vault carries only registry metadata about other vaults. Server-bound vaults sync exclusively with their bound server.

## Payload & Data Classification

| Artifact / Mechanism | Plaintext Secrets | Encrypted Secret Material | Device-Local Credential Refs (`keychain://`) | Portable Auth Metadata |
| --- | --- | --- | --- | --- |
| **Google Drive Incremental / Snapshot Sync** | Never | Vault-bound AES-256-GCM record envelopes, including saved passwords and Vault SSH keys | OS login credential references are not exported | Stable identity associations, nested groups, and supported host settings |
| **Shellumi Server Incremental Sync** | Never | Encrypted under vault DEK (`aes256gcm_dek_v1`) | Filtered/reconciled on `merge_synced_protocol_config` (`SYNC-005` cleanup pending) | `sync_id`, `identity_sync_id`, auth method |
| **Full-Vault Export / Encrypted Backup** | Never | Authenticated backup format; CLI legacy format has separate limitations | No new OS host password references | Coverage varies by export path; see [Known Issues](../project/known-issues.md) |
| **Google Drive Restoration** | Never in storage or transit | Decrypted locally using the recovered vault key | OS host password references are not restored | Supported records and encrypted password and Vault SSH key envelopes; file links are device-local |

```mermaid
sequenceDiagram
    participant C as Shellumi Client
    participant G as Google Drive appDataFolder
    C->>G: List vault snapshot files & verify publication DAG
    C->>G: files.generateIds (obtain immutable file ID)
    C->>G: Create new immutable encrypted snapshot (If-None-Match: *)
    C->>G: Read back & verify created snapshot (handles lost ACKs / HTTP 409)
```

---

## OAuth 2.0 PKCE & Configuration

- **Protocol:** OAuth 2.0 Authorization Code Flow with PKCE (`RFC 7636`, 32-byte random verifier, SHA-256 challenge) and cancellable loopback callback (`OAuthCallbackListener::wait_for_code_cancellable` on `127.0.0.1`).
- **Configuration Precedence (`resolve_google_oauth_config`):**
  1. **Advanced Developer / Self-Build Override:** Optional explicit Client ID (and optional Client Secret) entered in the Setup Wizard or Settings.
  2. **Packaged Release Configuration:** Build-time `SHELLUMI_GOOGLE_OAUTH_CLIENT_ID` (and optional `SHELLUMI_GOOGLE_OAUTH_CLIENT_SECRET`) injected by `.github/workflows/release.yml` via `option_env!`.
  3. **Development Environment Variable:** `SHELLUMI_GOOGLE_CLIENT_ID` (and optional `SHELLUMI_GOOGLE_CLIENT_SECRET`).
  4. **Credential Store:** Account-scoped Client ID persisted in the OS credential store.
  - Placeholder IDs (such as `shellumi-desktop`) are rejected. Unconfigured self-builds remain fully functional local-first and surface an **Advanced OAuth Configuration** panel rather than failing silently.
- **Required Settings:**
  - Explicit vault opt-in in **Settings → Synchronization** or Setup Wizard (stored in the encrypted default registry).
  - Valid OAuth token (`OAuthTokenBundle` in OS credential store or `SHELLUMI_GDRIVE_TOKEN` for CLI/automation).
  - Vault passphrase (`SHELLUMI_VAULT_PASSPHRASE` for CLI/background sync).
- **Transport:** Uses `SystemHttpTransport` (`curl` subprocess with stdin headers/body to avoid exposing bearer tokens in `ps` arguments).

---

## Manual and automatic synchronization

For a personal vault, open **Settings → Synchronization**, connect Google Drive, explicitly enable consent for the active vault, and select **Sync with Google Drive now**. Both the vault and the default registry must be unlocked. Authentication alone does not enable uploads. Manual sync is experimental until the applicable data-integrity and live acceptance gates pass.

Sync exchanges encrypted records, not a copy of a live SQLite database. Recordings, device-local settings, and keys stored as File are not covered by this Drive path. Vault SSH keys require a v5-capable Shellumi build on each device. Older backups remain readable on newer builds; older builds refuse a v5 publication. Previous immutable backups may still contain a key after it is moved to File or removed. CLI coverage and real two-device Drive acceptance are tracked separately.

**Automatic sync** is off by default. After granting consent, enable it under **Settings → Synchronization** for the active personal vault and choose **5, 15, 30, or 60 minutes** (15 by default). Shellumi starts a background run once that vault and its default registry are unlocked, then waits the selected interval between runs while Shellumi is open. It does not run while the app is closed, start a sync for inactive vaults, or sync after every edit. **Sync with Google Drive now** remains available. Conflicts pause the timer until reviewed; errors are shown without retrying faster than the selected interval. Unlock-envelope changes require manual sync.

When sync reports a conflict, **Keep Local** keeps the copy on this device and **Accept Remote** takes the Drive copy. Nothing is selected by default. **Apply All Resolutions** is enabled only after you explicitly choose a version for each conflicting record. Host and identity conflicts identify changed fields, including a changed saved password, without displaying credential values. Cancel leaves records unchanged and automatic sync paused; run **Sync with Google Drive now** to review again.

Record comparison is version-based. Independent edits to the same record can go unreported when one version is higher than the other. The review dialog only handles conflicts reported by sync; it does not detect all offline divergences.

Locking the required vault, switching away, or turning off automatic sync stops new steps for that window. A request already sent can still finish on Drive. Before applying a scheduled result, Shellumi checks that the local inventory has not changed since export, preserving any concurrent edits. Live account and cross-device acceptance remain **NOT TESTED**. See [Known Issues](../project/known-issues.md) and [Release Candidate Checklist](../qa/release-candidate-checklist.md).

## Authenticated Revision Protocol & Cryptography

- **AEAD Envelopes:** Published records are encrypted with `AES-256-GCM` under the vault DEK, with AAD bound to vault, entity type, and object ID.
- **Authenticated `cloud_state` DAG (v1):** Independent `key` and `metadata` histories bind protocol version, vault ID, component name, generation, sorted parent IDs, and SHA-256 content hash with `HMAC-SHA-256` under the vault DEK.
- **Create-Only Optimistic Concurrency:** Every update creates a brand-new immutable file via `files.generateIds`; existing cloud objects are never patched or overwritten. Lost acknowledgments are accepted only after exact read-back.
- **Default Vault Isolation:** The default vault publishes its own inventory and encrypted registry metadata. A secondary vault publishes its own inventory independently; its unwrapped DEK and contents do not belong in the default snapshot.

---

## Password Rotation, Recovery & Current Limitations

- **Password Rotation:** Re-wraps the DEK in `VaultManifest` and appends a signed node to `key` history; historical cloud snapshots remain readable by the DEK they were sealed under, so password rotation does not revoke previously disclosed DEKs or historic backups.
- **No Automatic Cloud Pruning:** Immutable snapshots accumulate on Drive; no automatic pruning is implemented.
- **Installation identity:** Normal desktop sync uses a persistent installation ID unless explicitly overridden.
- **Verification Scope:** Automated tests verify create-only concurrency, HTTP 409 read-back, tampered DAG rejection, and second-device restoration against a controlled HTTP fixture; live Google Drive account acceptance remains separate (`NOT TESTED`).

---

## Developer & Release OAuth Credential Configuration and Rotation

- **Local Developer Builds (`build-local-app.sh`):**
  - Store the Google Cloud Desktop OAuth JSON outside the repository at `~/.config/shellumi/google-oauth.json` with `0700` directory permissions and `0600` file permissions (`{"installed":{"client_id":"...","client_secret":"..."}}`).
  - `./build-local-app.sh` automatically discovers and validates `~/.config/shellumi/google-oauth.json` (or `$SHELLUMI_GOOGLE_OAUTH_CONFIG`), exports `SHELLUMI_GOOGLE_OAUTH_CLIENT_ID` and `SHELLUMI_GOOGLE_OAUTH_CLIENT_SECRET` at build time, and logs configuration status without printing credential values.
  - Pass `./build-local-app.sh --local-only` to build explicitly without Google OAuth.
- **Official Releases (`.github/workflows/release.yml`):**
  - Configure repository variable `SHELLUMI_GOOGLE_OAUTH_CLIENT_ID` and repository secret `SHELLUMI_GOOGLE_OAUTH_CLIENT_SECRET` on `MJKhaani/Shellumi`.
  - Release builds fail validation if either value is missing or if `SHELLUMI_GOOGLE_OAUTH_CLIENT_ID` is not a valid `.apps.googleusercontent.com` client ID.
  - Regular PR/push CI (`.github/workflows/ci.yml`) does not require OAuth secrets.
- **Credential Rotation Procedure:**
  1. Generate a new Desktop OAuth client or client secret in Google Cloud Console (`shellumi` project).
  2. Update `~/.config/shellumi/google-oauth.json` (`chmod 600`) for local builds.
  3. Update `SHELLUMI_GOOGLE_OAUTH_CLIENT_ID` (via `gh variable set`) and `SHELLUMI_GOOGLE_OAUTH_CLIENT_SECRET` (via `gh secret set`) in GitHub Actions.
  4. Rebuild/release so `crates/shellumi-app/build.rs` (`rerun-if-env-changed`) recompiles with the updated `option_env!` values, then revoke the retired secret in Google Cloud Console after rollout.

### Desktop OAuth client distribution

Official builds use the release workflow's matching Desktop client ID and secret on all platforms. Users authorize with their own Google accounts; no personal developer OAuth JSON is required. Desktop client secrets are recoverable from binaries; never embed a web-client secret, service-account key, user access token or refresh token. For source builds without the packaged pair, supply both credentials through advanced configuration. Legacy ID-only configurations must be repaired or replaced with the matching official pair before sign-in or refresh. The synchronization settings show the persisted per-vault consent independently of account authentication.
