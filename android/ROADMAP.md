# Android implementation and integration backlog

Status: v0.0.4-alpha compiled and packaged; Android unit tests/lint and six native tests passed, formatting failed. Exact rustfmt corrections applied on Android branch; Clippy and v0.0.5-alpha build/acceptance pending. Do not release as production.

## P0: build and safety acceptance

- Resolve all Android cross-compilation issues with shared shellumi-core and shellumi-terminal (portable-pty, platform logging, credential store and Rust TLS roots). No change to either crate belongs in this branch.
- Generate and commit Android-specific Cargo.lock, Gradle wrapper and Gradle dependency verification metadata. Audit ssh2/libssh2/OpenSSL dependency versions, licenses, advisories and modern/legacy algorithms. Existing desktop OpenSSH options cannot be assumed available.
- Verify JNI symbols, Android arm64 and emulator x86_64, 16 KiB alignment (ELF and APK zip alignment), SDK/NDK requirements, native crashes, memory budgets and lint. Android CI added on separate ci/android-build; no root workflow changes here.
- End-to-end test local SSH server with password and correct pin, blank pin and changed key (assert no auth requests), authentication failure, Unicode, ANSI, protocol replies, input saturation, resize, DNS timeout, disconnect while connecting and network loss. Test Cisco IOS/NX-OS without enabling insecure algorithms globally.
- Instrumented storage tests for process restart, authenticated corruption, missing key, interrupted write and inventory loss. Optional device-credential app-level lock and first-launch setup added; test lifecycle, recreation, credential removal and picker grace. Authentication-bound Keystore keys, independent vault password and biometric unlocking remain. Review Kotlin immutable secret strings, native buffering and log redaction.

## P1: mobile SSH experience

- Styled span renderer, cursor overlay, bounded history, committed IME text, sticky Ctrl/Alt, application cursor and explicit bracketed paste added; verify device behavior, optimize redraw/serialization, add accurate wide-character geometry, cursor shapes, terminal selection, reliable IME backspace/composition and full hardware keyboard modifiers.
- Six bounded independent sessions and tab navigation added; verify real isolation, shutdown and cancellation races. Android foreground service with correct notification and OS lifecycle policy remains. Mosh roaming is not yet available.
- One-off private key authentication and explicit reusable encrypted private-key identities added. Hierarchical groups with nearest-parent SSH key inheritance, host override and explicit opt-out added. Device-local v1 flat labels migrate to v2 inventory on next save. Password identities, Windows/RDP identity inheritance, biometric vault gate, certificate auth, keyboard-interactive and MFA, agent forwarding only by opt-in remain. Shared domain interoperability is not yet implemented.
- SFTP browsing, bounded text preview, 8 MiB upload/download through Storage Access Framework, progress, size verification and exclusive temporary upload added. Verify no overwrite on supported servers, transfer cancellation, provider write failures and interruption. Large streaming transfers, resumability, stronger integrity checks, cleanup, remote editor, SSH jump hosts and port forwarding remain. No desktop shell executable assumption.
- Official 256px hover logo added; adaptive icon, complete icon pack, accessibility and tablet layouts remain.

## P2: shared core work in separate branches

Core branch core/android-portability exists and excludes desktop PTY dependencies on Android. Proposed further core branches (not created): core/mobile-vault-bridge, core/mobile-sync-bridge. CI branch ci/android-build integrates both branches for verification.

1. Portability: Android-only exclusion of desktop PTY implemented on core/android-portability; verify both ABIs and desktop behavior; add Android credential adapter, TLS roots and Android tracing sink, make cross-compilation part of shared CI.
2. Vault bridge: typed JNI/UniFFI-safe API for per-vault Turso storage, Argon2id password wrapping, vault catalog, identities/groups/snippets/known hosts, transactions, migrations and backup/restore. Do not reinterpret local Android inventory as desktop vault data. Design explicit import with validation and rollback.
3. Sync: reuse desktop authenticated Google Drive encrypted revisions and server v2+ negotiated protocol, refresh credentials via Android Keystore, device enrollment (Ed25519/X25519), offline queues, conflict/revocation/recovery and WebSocket notifications. Android OAuth registration differs from desktop; never embed desktop client secrets. Test interoperability with desktop and Shellumi Server before enabling either provider.
4. Native RDP/VNC: adapt existing Rust engines, verified TLS pinning, framebuffer renderer, touch/mouse/keyboard, clipboard policy, display resizing. No synthetic frames or fake connected status.
5. Native packaging and updates: signed APK/AAB, release channel and update mechanism, Android permission and signing policy. Publish only verified artifacts.

## Isolation

Every commit on android-client must add/modify only android/**. Changes needed outside that folder are tracked here and must be implemented on independently reviewed branches. No changes to main, tags, desktop release or shared Cargo.lock in this increment.
