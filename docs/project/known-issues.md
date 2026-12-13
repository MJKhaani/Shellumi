[Documentation Home](../README.md) > [Project](README.md) > **Known Issues**

# Canonical Known Issues & Defect Register

This document is the **canonical defect register** for Shellumi (baseline `7244263`). Other documents reference these stable Issue IDs rather than maintaining duplicate defect lists.

> **Scope Distinction:** Synchronization defects (`SYNC-001`..`SYNC-006`) affect cross-device synchronization, full-vault export/import, or multi-device identity/host matching. They do **not** prevent standalone local vault operation, local SSH/SFTP/terminal testing, or single-device acceptance testing.

---

## SSH: Windows and older OpenSSH host prompts

Some direct saved hosts reported an unsupported host-key prompt without a visible explanation. The desktop controller supports modern and older known first-contact formats and uses the centered shared safety alert for trust prompts. Background legacy capability queries no longer request a Windows console. Native Windows acceptance against the reported legacy RSA host and confirmation that no windows flash remain unverified. Proxy and jump host flows are unchanged.

## Confirmed Defects

### `DISCOVERY-VMWARE-001` — vSphere inventories aborted with a generic limit error

On the discovery branch, Shellumi could abort an entire ESXi or vCenter inventory
when a single guest reported more than 32 usable addresses. It now keeps a bounded
list of hints per guest, requests smaller pages, and distinguishes response-size,
XML, page, and inventory-object limits. Native acceptance against live ESXi and
vCenter is pending; the desktop preview still caps results at 1,024 rows.

### `LOGS-UI-001` — Session Logs used replay-dialog layout (fixed; native acceptance pending)

Session Logs now uses the standard inventory background, searchable List and Grid views, and a replay-only Back action in the top toolbar. The legacy bottom strip and empty Replay Viewer tab were removed. Verify focus, playback and inventory layout at the minimum window size on a native desktop.

### `PALETTE-001` — Shortcut stops reopening after Escape (fixed; native acceptance pending)

Closing the palette now restores focus to its previous control or to the application root. Broadcast and other terminal commands are filtered to applicable views. Verify shortcut → Escape → shortcut from Hosts and an active terminal; the graphical regression exercises the real application keyboard path.

### `SESSION-TOOLS-001` — Side panel lingered after returning to or reopening a session

A click on the exposed terminal or remote desktop now dismisses its panel,
without swallowing the click. Terminal tools use the session tab ID rather than
a window-wide open flag. Verify with the graphical terminal and VNC harnesses;
native visual acceptance remains separate.

### `SERIAL-001` — Serial adapter hardware acceptance (open)

Desktop and CLI use native serial connections instead of `screen`, validate device and framing and report open errors. Hardware acceptance on Windows COM, macOS callout devices, and Linux tty devices is pending. Reconnect refuses an adapter without a verifiable identity; select it again manually. Verify non-default framing, busy ports, permission errors, unplug and reopening the same adapter.

### `FIDO-001` — OpenSSH provider and native hardware acceptance (open)

Desktop FIDO2 enrollment requires a PATH-visible OpenSSH build with a working internal FIDO provider for both generation and authentication. Some system installations lack one. The device-local handle is not portable through vault copy or sync, and Shellumi does not automatically install the public key on servers. Native USB security key and PIN acceptance is pending.

### `SSH-001` — Saved SSH trust prompts outside direct terminal sessions (open)

The new in-app fingerprint check is limited to direct saved SSH terminals using saved credentials. Jump hosts, SFTP and tunnels still require separately established trust on saved-credential paths. An old fingerprint from custom/system known-host files may not appear in the warning. Only a single literal entry in the standard per-user file can be replaced in-app; consult OpenSSH or the administrator for other entries.

### `AUTH-VAULT-01` — Host passwords are not portable

The encrypted default personal vault can opt in to local-only RDP/VNC host passwords. Google Drive and Shellumi Server do not carry these passwords. Legacy snapshot export/import stops rather than omitting them. SSH/SFTP need a session-bound AskPass transport for vault secrets before the same local storage option can be enabled there. An explicit credential backup/restore draft uses a separate Drive namespace for an encrypted default personal vault. It does not migrate existing history, continuously sync credentials, or share them via Shellumi Server. Passphrase-protected default-vault SSH imports have a separate direct connection path; team sharing, custom routes, hardware-backed or unencrypted keys, SFTP/workspaces and crash-atomic cross-store restore are still pending. See [Credential storage](../security/credential-storage.md).


### `HISTORY-001` — Saved history and session command reporting differ

A shell can report its prompt and working directory without reporting any
command text. History now offers a separate, explicitly loaded saved history
view for supported SSH sessions. Custom history files, unsaved shell history,
SSH jump hosts, imported-key SSH sessions, and Windows clients cannot use this
reader. Servers that reject extra SSH channels cannot use it either. Native and
external SSH acceptance are pending.

### `MON-001` — Terminal resource platform limits (native acceptance pending)

The original sampler required noninteractive key authentication and only collected Linux counters. The draft extends collection to macOS and uses the authenticated direct terminal on Unix clients when available, including password-based terminals. Compatibility depends on the remote server allowing separate SSH command sessions. Cisco IOS, IOS XE and NX-OS use an isolated foreground-independent SSH CLI only for recognized Cisco hosts with separate monitoring enabled. The collector reads the OS with `show version` and uses fixed read-only commands; it does not use SNMP. Device output and command permissions vary by model and firmware. If the host rejects the separate login or returns an unsupported report, measurements are unavailable. Verify with disposable real hosts using [the acceptance checklist](../qa/next-release-manual-acceptance.md#optional-resource-and-reachability-monitors).

### `GROUP-001` — Group creation and inspector navigation (native acceptance pending)

At baseline `fa95cdf`, the new-group action was not reachable from the Hosts toolbar and the group card opened a legacy context menu for management. The proposed remediation exposes standalone group creation and inspector details, rejects duplicate creation and invalid ports, preserves existing tags, and retains the selected filter on rename. Verify empty groups, save/cancel, duplicate names, rename/delete and view retention on macOS, Linux and Windows. The reported jump from Hosts to Overview still requires a native reproduction.

### `GROUP-002` — Extended group portability (open)

Nested groups and Windows identities are supported locally; the schema-33 migration fixture covers preservation of both links across separate encrypted vaults. Local identity deletion and Drive consent now reject incompatible group operations before mutating data. The next-release graph model validates complete hierarchies, orders parents before children and resolves both identity slots through vault-local stable-ID mappings. Schema 34 adds persistent group UUIDs; the storage graph export and transactional merge preserve UUIDs across rename and reject collisions and unresolved identities. Authenticated local inventory backup/restore is now wired through Settings for extended groups, with transactional identity and startup snippet remapping into an empty matching vault. Unsupported linked entities are rejected; secrets remain device-local. Drive now rejects unsupported snapshots before publishing, and the inspector explains the specific backend restriction. A standalone v3 reader now validates the authenticated wrapper, stable link IDs, dual roles and tombstones, with detached receiver fixtures. Google Drive still needs migration across accepted v2 heads, runtime cutover, and transactional full-inventory apply before the restriction can be lifted. Shellumi Server needs its own negotiated capability and compatible authenticated outbox and receive path. The restriction stays on both until multi-device acceptance. CI and native verification pending.

### `GROUP-003` — Parent group omitted nested hosts (fixed; native acceptance pending)

The Hosts view and group inspector previously matched only the selected group name. Grid, List, and the inspector now use the same descendant-aware host filter and includes nested hosts in group totals. Native click-through acceptance is pending.

### `UPDATE-002` — What's New heading collapses (native acceptance pending)

The release notes heading and version could wrap one character at a time and push the notes offscreen. The title now takes the available header width beside **Done**, and the release notes scroll separately below it. Check **About Shellumi → What's New** at the minimum window size and after resizing on a native desktop.

### `UPDATE-001` — Verified updates and installation (open)

Release discovery, persisted channels, opt-in startup checks and bounded signed download staging are implemented on next-release. An explicitly opt-in experimental Windows side-by-side installer waits for normal exit and launches a separately installed bundle; production activation, native acceptance, health confirmation, automatic rollback, shortcut switching and macOS/Linux installation remain open. Official signing requires a provisioned Ed25519 key and a matching build-time public key. See [Update signing](../development/update-signing.md).

### `DRIVE-UI-001` — Drive synchronization is not ready for unattended operation

The Settings and backup pages contain manual sync actions, but OAuth configuration/token refresh occurs synchronously on the UI thread before checking persisted consent. The core `SyncScheduler` is initialized and notified of some mutations, but no production scheduler polling or completion integration was found in the indexed app source. The proposed patch moves token refresh to the worker after consent, adds an in-process single-flight gate, preserves status across registry refresh, and rejects stale UI completions. In-flight cancellation, atomic local reconciliation, persisted per-vault scheduling and cross-process exclusion remain open. Implement visible manual and automatic modes only with explicit per-vault consent, single-flight execution, safe retry, persistent installation ID, cross-device conflict handling and native/live acceptance. Resolve relevant `SYNC-001`–`SYNC-006` risks before enabling unattended writes.

### `SEC-LOG-001` — Diagnostic content needs end-to-end secret redaction

The logging layer filters dependency targets and named sensitive fields, but generic debug/error/message fields can still contain arbitrary values. The proposed HTTP request/response and OAuth token-bundle Debug implementations redact payloads, headers and token values; audit all log sites, OAuth/HTTP errors, protocol errors, diagnostic copies, recordings, crash output and OS sinks using synthetic sentinel secrets. Do not infer a confirmed credential disclosure from this source-level risk.

### `RD-AUDIO-01` — RDP packets could arrive without starting playback

The previous sound backend created a native stream but never started it. Shellumi now explicitly starts the output stream and reports active only after successful startup. Verify playback through a live Windows RDP host and local default audio device; actual speaker output and reconnect behavior remain unverified. RDPSND supports negotiated 16-bit mono/stereo PCM at 22.05, 44.1, or 48 kHz; older wave forms and compressed codecs remain unsupported. See [Remote Desktop](../user-guide/remote-desktop.md).

### `RD-INPUT-01` — RDP desktop renders but interactive input remains unverified

A macOS user reported a visible Windows desktop after the auto-logon mitigation, but mouse and keyboard interaction did not work. The prior log established frame delivery, not input delivery. Remote desktop focus and hit-testing have been isolated from the terminal workspace; trace counters distinguish UI rejection, command admission and IronRDP queue admission. The user subsequently confirmed mouse input works on macOS x86_64 at the audited source baseline; keyboard and full native acceptance remain pending. The user also reported significantly improved responsiveness in the release build compared to the debug build; no controlled benchmark has been completed. A later write-response error and TCP reconnect failures also require independent transport investigation. See [settings diagnostics](../user-guide/settings.md).

### `RD-GPUI-14` — Remote desktop presentation acceptance remains open

Production canvas and lifecycle changes have unit and wire-level regression assertions. A separate visible-canvas deadline and saved-host retry resolution have been implemented; the new deadline tests and retry paths still require GPUI/live verification. CI run `46413067840` passed macOS and Windows, but the Linux VNC fixture failed after framebuffer conversion with no active window, viewport, or scene submission. Linux CI now starts and checks an X11 window manager and the fixture requests native window activation; the latest Linux graphical harness job passed in CI run 46588928903. Native external-server rendering and pixel readback remain separate acceptance gates. Reproduce the original macOS symptoms with disposable RDP and VNC hosts, verify deterministic pixels through the production GPUI renderer, and record the first failed checkpoint if the desktop remains blank. See [remote desktop acceptance](../qa/remote-desktop-acceptance.md).

### `SYNC-001` — Schema-32 migration generates synchronization identifiers from local row IDs
- **Severity:** High
- **Current Status:** Open
- **Affected Operating Modes:** Shellumi Server Sync, Google Drive Sync (multi-device vaults with pre-Schema-32 records)
- **Affected Platforms:** macOS, Windows, Linux
- **Root Cause:** Prior migration 31→32 backfilled `sync_id` from local row IDs. Next-release generates random UUIDs for missing IDs instead, including schema-34 backfill. Already published deterministic IDs are intentionally retained until provenance can be reconciled; those existing IDs remain a cross-device risk.
- **User Impact:** Two devices that independently created pre-Schema-32 hosts or identities with the same local row IDs (e.g., `id = 1`) receive colliding `sync_id` values during synchronization.
- **Relevant Source Files:** `crates/shellumi-storage/src/lib.rs` (migration 31→32), `crates/shellumi-storage/src/server_sync.rs`
- **Reproduction Scenario:** Create host #1 on Device A and a different host #1 on Device B before Schema 32, upgrade both, and sync into a shared/synced vault.
- **Existing Mitigation:** Newly created post-Schema-32 records generate random UUIDs; standalone local vaults are unaffected.
- **Recommended Correction:** Generate cryptographically random UUIDv4 identifiers during migration when no verified server provenance exists, or reconcile provenance deterministically before assigning `sync_id`.
- **Verification Requirements:** Two-device pre-Schema-32 upgrade and sync convergence test verifying zero `sync_id` collisions.

### `SYNC-002` — Incoming host synchronization can match unrelated hosts by name
- **Severity:** High
- **Current Status:** Open
- **Affected Operating Modes:** Shellumi Server Sync
- **Affected Platforms:** macOS, Windows, Linux
- **Root Cause:** Previously `server_sync::apply_change_item()` fell back to matching an existing local host by display name. Next-release removes that fallback and name-based host tombstones, binds incoming payload IDs to the record ID, and applies each incoming record transactionally. CI/native acceptance pending.
- **User Impact:** An incoming host from another device with the same display name (e.g., `prod-bastion`) can overwrite an unrelated local host's endpoint, port, or authentication configuration.
- **Relevant Source Files:** `crates/shellumi-storage/src/server_sync.rs`
- **Reproduction Scenario:** Device A creates local host `web-1` (IP `10.0.0.1`); Device B creates a different host `web-1` (IP `10.0.0.2`) and syncs before Device A's `sync_id` is reconciled.
- **Existing Mitigation:** None automatic when `sync_id` differs and `name` collides.
- **Recommended Correction:** Remove unverified name-based overwrite fallback; surface a conflict or create a distinct host record with disambiguated metadata.
- **Verification Requirements:** Sync replay test with distinct `sync_id` values and identical `name` proving both hosts remain distinct.

### `SYNC-003` — Identity deletion can unintentionally change effective authentication
- **Severity:** High
- **Current Status:** Open
- **Affected Operating Modes:** Standalone Local, Google Drive Sync, Shellumi Server Sync
- **Affected Platforms:** macOS, Windows, Linux
- **Root Cause:** Previously deleting an identity cleared its host association without a blocked-auth marker. Next-release marks affected hosts unresolved on both local and remote deletion, and remote group dependencies are blocked as well. A deliberate group edit clears the marker. CI/native acceptance pending.
- **User Impact:** Connecting to a host after deleting its identity may attempt an inherited group identity or unexpected auth method instead of failing closed or prompting.
- **Relevant Source Files:** `crates/shellumi-storage/src/lib.rs`, `crates/shellumi-storage/src/server_sync.rs`
- **Reproduction Scenario:** Assign Identity X to Host H inside Group G (which has Group Identity Y), delete Identity X, and inspect Host H's effective authentication.
- **Existing Mitigation:** `auth_dependency_unresolved` tracking exists for incoming sync dependencies, but local `ON DELETE SET NULL` still clears the foreign key.
- **Recommended Correction:** Mark affected hosts explicitly as `auth_dependency_unresolved` / blocked until the user selects a replacement credential.
- **Verification Requirements:** Storage + connection dispatch test proving identity deletion blocks silent auth fallback.

### `SYNC-004` — Full vault export/import does not consistently preserve stable object associations
- **Severity:** Medium
- **Current Status:** Open
- **Affected Operating Modes:** Encrypted Vault Export/Import, Google Drive Sync, Backup/Restore
- **Affected Platforms:** macOS, Windows, Linux
- **Root Cause:** Previously full vault export/import omitted stable IDs and carried local credential references. Next-release exports available stable host/identity IDs, portable settings and startup snippet names, imports dependencies first, and rejects ambiguous or foreign numeric associations rather than guessing. SQL import is transactional; mixed-client name-keyed record reconciliation, workspace references, tombstones, credential cleanup and cross-store manifest crash atomicity remain open. Verification pending.
- **User Impact:** Restoring or importing a full-vault export can lose stable cross-device `sync_id` associations and carry device-local `keychain://` references that do not exist on another machine.
- **Relevant Source Files:** `crates/shellumi-storage/src/lib.rs`, `crates/shellumi-core/src/sync.rs`
- **Reproduction Scenario:** Export an encrypted vault with host-to-identity links, import it on a second device, and run incremental sync.
- **Existing Mitigation:** Encrypted payloads protect confidentiality at rest/in transit; local single-device backup/restore works when OS keychain items are still present.
- **Recommended Correction:** Export stable `sync_id` and `identity_sync_id`, and strip or mark device-local `keychain://` references explicitly during cross-device export/import.
- **Verification Requirements:** Round-trip export/import test across two simulated devices verifying preserved `sync_id` associations and safe handling of non-portable credential refs.

### `SYNC-005` — Incoming synchronization bypasses journaled cleanup of incompatible credentials
- **Severity:** Medium
- **Current Status:** Open
- **Affected Operating Modes:** Shellumi Server Sync, Google Drive Sync
- **Affected Platforms:** macOS, Windows, Linux
- **Root Cause:** When incoming host synchronization invalidates incompatible local credential references (`merge_synced_protocol_config`), it strips them from `protocol_config` without staging/committing an entry in the `credential_operations` journal.
- **User Impact:** Orphaned secrets can remain in the OS credential store after remote host updates change authentication modes.
- **Relevant Source Files:** `crates/shellumi-storage/src/server_sync.rs`, `crates/shellumi-storage/src/lib.rs`
- **Reproduction Scenario:** Device A saves a host with a host-specific password in OS Keychain; Device B updates the same host to public-key auth and syncs; Device A applies the update without cleaning the old Keychain entry.
- **Existing Mitigation:** Local edits in `save_host_with_identity_and_journal_tx()` use the `credential_operations` journal properly.
- **Recommended Correction:** Stage and commit a `credential_operations` cleanup entry whenever incoming sync invalidates a local credential reference.
- **Verification Requirements:** Sync-merge test verifying orphaned credential references are queued in `credential_operations` and cleaned post-commit.

### `SYNC-006` — Google Drive defaults to the shared installation identifier `desktop-app`
- **Severity:** Medium
- **Current Status:** Open
- **Affected Operating Modes:** Google Drive Sync
- **Affected Platforms:** macOS, Windows, Linux
- **Root Cause:** Prior desktop Google Drive sync fell back to the static string `"desktop-app"`. Next-release persists a randomly generated installation UUID outside the synchronized vault using atomic no-clobber publication; both sync entry points use it unless explicitly overridden. CI/native verification pending.
- **User Impact:** Multiple desktop installations using Google Drive sync without `SHELLUMI_DEVICE_ID` set appear under the same device identifier in revision metadata.
- **Relevant Source Files:** `crates/shellumi-app/src/actions/sync.rs`
- **Reproduction Scenario:** Configure Google Drive sync on two desktop machines without setting `SHELLUMI_DEVICE_ID`.
- **Existing Mitigation:** Users can explicitly set `SHELLUMI_DEVICE_ID` in the environment as a workaround.
- **Recommended Correction:** Generate and persist a random UUIDv4 installation identifier per installation on first launch.
- **Verification Requirements:** Multi-device Drive sync test confirming distinct persisted installation IDs by default.

### `RD-002` — Remote desktop P0 safety and acceptance remain incomplete
- **Severity:** Critical
- **Current Status:** Open
- **Affected Operating Modes:** Remote Desktop (RDP and VNC)
- **Affected Platforms:** macOS, Windows, Linux
- **Details:** Recovery coordination and submission failures, download ownership and cleanup, upload revocation, initial policy, and session identity require further work and production-path verification. RDP download cleanup checks an ownership flag but does not verify that a pathname still identifies the original file. See [remote desktop acceptance](../qa/remote-desktop-acceptance.md) for the partial collision mitigation and acceptance limitations.
- **Verification Requirements:** Complete the P0 regression evidence and platform/live acceptance; do not treat the existing Round 4 test names as full case coverage.

### `RD-001` — Ambiguous RDP resize timeouts can permit overlapping remote negotiations
- **Severity:** Medium
- **Current Status:** Open
- **Affected Operating Modes:** Remote Desktop (RDP)
- **Affected Platforms:** macOS, Windows, Linux
- **Root Cause:** `MS-RDPEDISP` / `ironrdp_displaycontrol` does not expose per-request acknowledgement or rejection PDUs with request IDs. `RdAutoResizeState` tracks one local in-flight request, but a local timeout does not prove remote cancellation, so bounded retries (up to 2) can overlap an unresolved server-side resize.
- **User Impact:** Under slow or congested RDP links, an earlier resize and a retry can race, causing brief resolution oscillation or ambiguous dimension matching.
- **Relevant Source Files:** `crates/shellumi-app/src/main.rs` (`RdAutoResizeState`), `crates/shellumi-rdp/src/lib.rs`
- **Reproduction Scenario:** Trigger dynamic resize or Match Viewport over a high-latency RDP connection where `RemoteResize` arrives just after the local timeout expires.
- **Existing Mitigation:** Single-in-flight coordinator, `layout_epoch` validation, `auto_cancel_generation` tokens, and conservative `settling_after_timeout` suppression (suppressing automatic retries after timeout until late confirmation, manual resize, or reconnect).
- **Recommended Correction:** Verify conservative post-timeout recovery against a live RDP server under artificial latency.
- **Verification Requirements:** Delayed-response RDP resize simulation (implemented) + live Windows/`xrdp` acceptance test (`NOT TESTED`).

---

## Platform, Security & Operational Gaps

| ID | Summary | Severity | Status | Affected Scope | Details |
| --- | --- | --- | --- | --- | --- |
| `PLAT-001` | Windows interactive GUI, `windows_subsystem = "windows"`, `CREATE_NO_WINDOW`, `PasswordVault`, and askpass pipe behavior | High | `NOT TESTED` | Windows desktop | Compiles & passes CI unit tests; requires interactive Windows verification ([Native Testing](../qa/native-testing.md)). |
| `PLAT-002` | Linux interactive GUI (GNOME/KDE, X11/Wayland) and `secret-tool` Secret Service behavior | High | `NOT TESTED` | Linux desktop | Compiles & `.deb` builds in CI; requires interactive Linux desktop verification ([Native Testing](../qa/native-testing.md)). |
| `SEC-001` | CLI `--passphrase` / `--password` / `--token` arguments visible in local process list (`ps`) | Medium | Open | `shellumi-cli` | Prefer `SHELLUMI_VAULT_PASSPHRASE` / `SHELLUMI_GDRIVE_TOKEN` env vars where supported; see [CLI Reference](../reference/cli.md). |
| `TEAM-001` | Live Shellumi Server multi-client epoch rotation & collaboration relay end-to-end verification | Medium | `NOT TESTED` | Shellumi Server Sync | Deterministic client & two-server tests pass locally; live external server QA pending ([Verification Status](../qa/verification-status.md)). |

---

## Proposed Research & Unverified Sync Concerns

The following topics are **not** confirmed implementation defects; they represent architectural hardening items under evaluation:

- **Tombstone Compaction Policy:** Evaluating safe epoch-based pruning of historical tombstones in long-lived vaults.
- **Three-Way Field Merge UI:** Exploring field-level merge UI for concurrent offline edits beyond current conflict-choice resolution.
- **Out-of-Order Group/Host Replay:** Evaluating deferred dependency queues when delta items arrive out of parent-child order.
- **Per-Entity Batch Commit Diagnostics:** Exposing granular per-entity rollback details on failed batch sync commits.

### GROUP-002 — Extended group portable backup and cloud synchronization

- **Open / release blocker:** Schema 33 stores local parent links and separate Windows/RDP identities. The group editor rejects extended settings for server-backed and opted-in Google Drive vaults. Portable export/import refuses vaults with extended groups because the existing format lacks a safe remapping strategy. Stable cross-device group IDs, portable identity reference remapping, server change application, and legacy-client negotiation must be implemented before enabling extended groups in synchronized vaults. Do not remove the guard to bypass the limitation. See [GitHub issue #6](https://github.com/MJKhaani/Shellumi/issues/6).

The experimental Desktop stable team vault workflow has a typed shared RDP
editor. Native multi-device acceptance, shared SSH/VNC launches, rotation and
old-epoch recovery remain unverified or unimplemented as described in the
synchronization architecture.

### WinRM login and Windows metrics

The experimental CLI checks only a configured HTTPS listener. The Windows
desktop adds an authenticated HTTPS PowerShell command console, optional
personal-vault password, and opt-in Windows metrics. Live Windows listener
acceptance, shared-vault WinRM credentials and non-Windows clients remain open in [issue #17](https://github.com/MJKhaani/Shellumi/issues/17).
