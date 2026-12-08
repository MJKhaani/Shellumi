# Android implementation and integration backlog

Status: v0.0.5-alpha APK passed CI and was installed on a physical Android device. Interactive terminal increment is under development; its new CI/device results are not yet established. This is not a desktop-parity release.

## P0: build and safety acceptance

- Resolve all Android cross-compilation issues with shared shellumi-core and shellumi-terminal (portable-pty, platform logging, credential store and Rust TLS roots). No change to either crate belongs in this branch.
- Generate and commit Android-specific Cargo.lock, Gradle wrapper and Gradle dependency verification metadata. Audit ssh2/libssh2/OpenSSL dependency versions, licenses, advisories and modern/legacy algorithms. Existing desktop OpenSSH options cannot be assumed available.
- Verify JNI symbols, Android arm64 and emulator x86_64, 16 KiB alignment (ELF and APK zip alignment), SDK/NDK requirements, native crashes, memory budgets and lint. Android CI now runs on every push to android-client.
- End-to-end test local SSH server with password and correct pin, blank pin and changed key (assert no auth requests), authentication failure, Unicode, ANSI, protocol replies, input saturation, resize, DNS timeout, disconnect while connecting and network loss. Test Cisco IOS/NX-OS without enabling insecure algorithms globally.
- Instrumented storage tests for process restart, authenticated corruption, missing key, interrupted write and inventory loss. Optional device-credential app-level lock and first-launch setup added; test lifecycle, recreation, credential removal and picker grace. Authentication-bound Keystore keys, independent vault password and biometric unlocking remain. Review Kotlin immutable secret strings, native buffering and log redaction.

## P1: mobile SSH experience

- Direct Android View terminal with native InputConnection, no separate command field, canvas rendering, hardware keyboard, IME composition/commit/delete, sticky Ctrl/Alt, explicit paste, pinch zoom, touch scrollback and PTY resize implemented. Validate on Gboard/Samsung Keyboard, physical keyboard, bash/zsh, Cisco CLI, vim, nano, top and tmux; verify IME lifecycle and no input duplication. Next: exact cell widths (including combining and wide glyphs), cursor shapes, mouse protocol, selection/copy, full modifier/function keys, lower-latency incremental frames, font/theme preferences, larger scrollback, accessibility and foreground service.
- Six bounded independent sessions and tab navigation added; verify real isolation, shutdown and cancellation races. Android foreground service with correct notification and OS lifecycle policy remains. Mosh roaming is not yet available.
- One-off private key authentication and explicit reusable encrypted private-key identities added. Hierarchical groups with nearest-parent SSH key inheritance, host override and explicit opt-out added. Device-local v1 flat labels migrate to v2 inventory on next save. Password identities, Windows/RDP identity inheritance, biometric vault gate, certificate auth, keyboard-interactive and MFA, agent forwarding only by opt-in remain. Shared domain interoperability is not yet implemented.
- SFTP browsing, bounded text preview, 8 MiB upload/download through Storage Access Framework, progress, size verification and exclusive temporary upload added. Verify no overwrite on supported servers, transfer cancellation, provider write failures and interruption. Large streaming transfers, resumability, stronger integrity checks, cleanup, remote editor, SSH jump hosts and port forwarding remain. No desktop shell executable assumption.
- Official 256px hover logo added; adaptive icon, complete icon pack, accessibility and tablet layouts remain.

## P2: shared core work in separate branches

Core branch core/android-portability exists and excludes desktop PTY dependencies on Android. Proposed further core branches (not created): core/mobile-vault-bridge, core/mobile-sync-bridge. Integrate reviewed shared-core branches into android-client for APK verification; main remains independent.

1. Portability: Android-only exclusion of desktop PTY implemented on core/android-portability; verify both ABIs and desktop behavior; add Android credential adapter, TLS roots and Android tracing sink, make cross-compilation part of shared CI.
2. Vault bridge: typed JNI/UniFFI-safe API for per-vault Turso storage, Argon2id password wrapping, vault catalog, identities/groups/snippets/known hosts, transactions, migrations and backup/restore. Do not reinterpret local Android inventory as desktop vault data. Design explicit import with validation and rollback.
3. Sync: reuse desktop authenticated Google Drive encrypted revisions and server v2+ negotiated protocol, refresh credentials via Android Keystore, device enrollment (Ed25519/X25519), offline queues, conflict/revocation/recovery and WebSocket notifications. Android OAuth registration differs from desktop; never embed desktop client secrets. Test interoperability with desktop and Shellumi Server before enabling either provider.
4. Native RDP/VNC: adapt existing Rust engines, verified TLS pinning, framebuffer renderer, touch/mouse/keyboard, clipboard policy, display resizing. No synthetic frames or fake connected status.
5. Native packaging and updates: signed APK/AAB, release channel and update mechanism, Android permission and signing policy. Publish only verified artifacts.

## Isolation

Android feature commits must add/modify only android/** (dedicated Android CI workflow is the exception). Changes needed outside that folder are tracked here and must be implemented on independently reviewed branches. No changes to main, tags, desktop release or shared Cargo.lock in this increment.

## Desktop parity acceptance matrix

Desktop is the functional reference, not its GPUI layout. Android should adapt workflows to phone/tablet touch and hardware keyboard. Never introduce a disconnected placeholder screen or a second incompatible encrypted-vault format as a substitute for shared-core integration.

| Milestone | Required behavior | Current Android status |
| --- | --- | --- |
| Terminal | Direct interactive remote PTY, live Ctrl/Alt/Tab, full-screen applications, touch selection/copy, scrollback, keyboard shortcuts, themes, font and performance | Direct-input increment pushed; full acceptance pending |
| Shared domain and vault | Multiple local/remote vaults, password-derived unlock, Android Keystore adapter, setup/resume/restore, migrations and credential references | Device-local inventory and optional device lock only |
| Hosts and identities | Protocol-aware host/group inventory, inherited SSH and Windows identities, password/key/passphrase handling, known hosts, search and filters | Local SSH host/groups and key identities; shared domain pending |
| Desktop-compatible SSH | Host verification, keyboard-interactive, legacy algorithm policy per host, proxies/jump hosts, forwarding, SSH agent policy | Direct libssh2 password/private-key auth only |
| SFTP and editor | Large streamed transfers, transfers screen, cancellation, rename/delete/create, conflicts, editor and safe save | Bounded browse/preview/transfer implementation |
| Workspaces/snippets | Saved layouts and sessions, snippets and explicit execution, terminal monitoring, session log policy | Multi-session tabs only |
| RDP/VNC | Reused Rust engines, interactive framebuffer, certificate policy, mobile gestures, keyboard and optional clipboard | Not implemented |
| Google Drive | Android OAuth PKCE, encrypted default vault and authenticated portable backup/restore, conflict/recovery | Not implemented |
| Shellumi Server | Multiple enrolled company vaults, negotiated capabilities, offline encrypted cache, sharing/access, token refresh, WebSocket and revocation | Not implemented |
| Platform and settings | Native navigation, adaptive phone/tablet layout, accessibility, safe notifications, background session service, diagnostics, version/channel and update policy | Initial native UI; not parity |
| Delivery | Stable development signing, locked dependencies, build artifacts per push, emulator and physical-device acceptance | Build workflow exists; stable signing and device automation pending |

Next core milestones must use separately reviewed branches and current desktop contracts: storage/vault first, then credential integration and sync. Validate interoperability using non-production test vaults before enabling access to real data. Do not merge the entire desktop branch blindly.

## Product requirement: equivalent desktop client

Android is a first-class Shellumi client, not an independent SSH product. The current local-only inventory is a prototype and must not be treated as the final vault model. The current main branch is the functional reference; its storage schema and sync contracts must be verified before integration.

### Required onboarding and interoperability gates

1. Start on a clean installation, resume an interrupted wizard, or unlock an existing vault without recreating it. Use the actual shared encrypted database, portable manifest and random DEK. Support a local-only setup, optional Google Drive restore/connect, and optional corporate server enrollment. Never force cloud sign-in.
2. Implement the platform Android Keystore credential backend and vault lifecycle; default vault metadata describes other vaults, each remote vault syncs independently with its own authenticated provider. Locking must clear derived UI state and fence sessions. Preserve prototype inventory during explicit migration and validate rollback.
3. Verify desktop-to-Android and Android-to-desktop encrypted vault restore, host/group/identity/snippet/workspace compatibility, conflicts, offline state, stale devices, revocation and credential recovery before production enablement.
4. Complete real SSH, SFTP, Telnet, Mosh, USB serial, local terminal, RDP and VNC connections. Native Android USB permission and USB serial drivers replace desktop device-file assumptions; Mosh must implement actual roaming transport, not label SSH as Mosh. No unsupported protocol is presented as working.
5. Complete transfers/editor, saved passwords, Windows and SSH identity inheritance, tunnels, jump hosts, snippets, workspaces, recording, settings, notifications and update handling. Use mobile-first navigation and tablet layouts, not a desktop layout screenshot.
6. Verify real physical-device interaction and network integration; CI compilation is not equivalent to full acceptance.

### Current implementation increment

- Dedicated Quick SSH and Quick SFTP actions and per-host SFTP entry point added on android-client; existing SFTP still has the documented transfer and editing limits.
- The separate `core/mobile-vault-bridge` branch starts from current main, with a shared `MobileLocalVault` adapter over desktop `HostStore`, `VaultManifest` and `VaultKey`. It provides create-only default-vault provisioning, password unlock and scoped storage access. The compatibility workflow tests desktop round-trip and compiles storage for Android ARM64/x86_64. This is not yet wired to Android UI or sync.
- Do not ship a second vault format, silently migrate schema-33 data using an older engine, or merge desktop changes without verification. Add Android JNI bindings, a real setup/unlock wizard, and explicit prototype migration after the portability gate. Keep the older prototype readable until a verified migration has completed.
