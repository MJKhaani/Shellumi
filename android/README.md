# Shared vault integration preview — Android 0.0.9-vault-alpha

This branch is an isolated test build of the real desktop vault architecture. It has application ID `org.shellumi.android.vaultpreview` so it can be installed alongside the existing alpha without erasing its inventory. It does not migrate prototype inventory or modify desktop releases.

The APK CI checks out the pinned shared core revision `74abf8fbf77bfa3b6a5ffef6ac323b531cce463e` into `.mobile-core/` at the repository root. For local builds, from the repository root first clone the same repository into that directory and check out that revision:

```sh
git clone https://github.com/MJKhaani/Shellumi.git .mobile-core
git -C .mobile-core checkout --detach 74abf8fbf77bfa3b6a5ffef6ac323b531cce463e
rustup toolchain install 1.100.1 --profile minimal
rustup target add --toolchain 1.100.1 aarch64-linux-android x86_64-linux-android
rustup override set 1.100.1
```

Then use the normal Android build instructions below. Do not commit the nested checkout. The preview adds a first-run password wizard, real desktop-format default vault, lock/unlock, JNI worker with opaque vault tokens, live host inventory and SSH host creation, manual and saved-password SSH/SFTP sessions, host editing and deletion, nested group editing, snippet creation and editing, and read-only workspaces and tunnels. Password identities are protected by Android Keystore; the shared database stores canonical vault-scoped credential references, not passwords. The Rust CredentialStore adapter uses the shared durable credential-operation journal for provisioning and recovery. Direct host identity overrides the nearest inherited SSH group identity. Saved-password connections require an independently verified host-key fingerprint; passwords are never returned in inventory JSON. Locking or leaving the foreground clears the active session and invalidates vault access (a bounded document-picker exception remains). Multiple independent local vaults, password identity rotation/deletion and random recovery-code generation are now implemented; their latest CI and device tests are pending. The preview adds reviewed import of passphrase-encrypted portable OpenSSH keys, in-memory SSH/SFTP authentication with a passphrase entered at connection time, and signed default-personal-vault credential backup export and fresh-install restore using the desktop recovery format. Keep the verification code and backup password separately; the restored vault uses the backup password and generates a new recovery code. Backup is limited to supported default-vault inventory and credentials (16 MiB); it does not back up other vaults, OAuth tokens or server enrollment. Google Drive live synchronization, server enrollment, Windows identities, prototype migration, remaining editors and other protocols remain unavailable. This device-local credential backend does not yet synchronize passwords. Physical-device Keystore and network integration tests remain required.

CI and device acceptance are required before promoting this branch to android-client. Do not use production or imported vaults until interoperability and recovery tests pass. Earlier alpha behavior is documented below for reference, not a claim about the preview.

---

# Shellumi Android — development alpha

Independent installable Android app. Android application development on branch `android-client` is confined to this directory, except for its dedicated CI workflow. Shared core changes should be developed separately and integrated only when necessary. The desktop workspace and packaging/mobile/android prototype are read-only for Android feature work. Native Android UI (Kotlin/Jetpack Compose) follows the repository's existing mobile feasibility decision; networking and terminal emulation remain Rust. No webview, cloud account, or telemetry.

## Build

Use `android-client` for both Android development and APK builds. The previously separate `ci/android-build` integration history (including the separately authored `core/android-portability` patch) has been fast-forwarded into this branch. `main` is unchanged.

Prerequisites: JDK 17, Gradle 8.9, Android SDK platform 35, Android NDK r28 or newer, Rust stable, cargo-ndk. On a clean checkout install cargo-ndk with `cargo install cargo-ndk --version 4.1.2 --locked`. Set ANDROID_NDK_HOME to the installed NDK and ANDROID_HOME to the SDK. Then:

```sh
cd android
bash scripts/build-native.sh
gradle :app:assembleDebug
adb install -r app/build/outputs/apk/debug/app-debug.apk
```

Open android/ in Android Studio after building native libraries. Minimum Android API 26; arm64-v8a and x86_64. Gradle wrapper, dependency locks and signed release are not provided yet. Do not ship until dependency audit, reproducible builds and 16 KiB native alignment are verified. The v0.0.4-alpha integration APK (run 46780721461, artifact 15556573873) compiled for both ABIs and passed Android unit tests/lint and six native tests; its overall workflow failed the Rust formatting gate. Exact rustfmt suggestions from that run have been applied to unchanged native source; verification remains pending. The v0.0.5-alpha integration build passed CI in [run 46783320200](https://github.com/MJKhaani/Shellumi/actions/runs/46783320200). Physical-device testing remains pending.

## Initial functionality (source implemented; not verified)

- First-launch setup prompts for optional Android device-credential app lock. Setup is independent of inventory existence and does not erase existing data. Device lock closes sessions on background/explicit lock (document-picker grace excepted) and prompts again on return. No separate biometric or vault-password cryptographic gate: Keystore encryption keys are not user-authentication-bound. This gate cannot protect against rooted/compromised OS or app-process access.

- Native installable launcher, local host CRUD, hierarchical groups, empty group CRUD, scoped browsing, search, host-level SSH identity overrides and nearest-parent inheritance (explicit opt-out).
- Encrypted device-local inventory: Android Keystore AES-256-GCM, versioned authenticated envelope, AtomicFile, no Android backup, no saved passwords. This is NOT a desktop-compatible vault or password-gated vault. Android Keystore availability/hardware level is device-dependent; no biometric gate is claimed.
- Quick connect using shared Rust destination validation; direct TCP SSH transport with Rust ssh2/libssh2; explicit SHA256 fingerprint pin before password or private-key authentication. Blank fingerprint discovers the key and refuses authentication; mismatch refuses authentication. Independently compare the fingerprint (e.g. console ssh-keygen -lf /etc/ssh/ssh_host_ed25519_key.pub; verify the actual negotiated host-key type) before entering it. The app does not silently trust or replace a pin.
- Up to six independent remote PTY sessions with tabs, monotonic session IDs and per-session queues using shared shellumi-terminal VT parsing, styled spans with ANSI/256/truecolor, visible cursor and the last 100 scrollback rows, resize, protocol replies, bounded input queue and cancellation.
- Private-key authentication: select a PEM/OpenSSH key with the system document picker (maximum 256 KiB), enter an optional passphrase; key stays in memory and is not saved. Actual supported key formats depend on libssh2/OpenSSL. Optional reusable private-key identities: explicitly save a selected key into a separate AES-GCM Android Keystore encrypted file, maximum 16 identities, select/delete from the connection dialog. No passphrase persistence, biometric gate, desktop interoperability yet; host and group SSH key assignment is supported.
- Live IME committed text, optional buffered input, sticky Ctrl/Alt, navigation keys, DECCKM-aware arrows, explicit clipboard paste confirmation and bracketed paste when negotiated. On-screen backspace is available even when an IME does not emit a delete event. Hardware key support and IME behavior need device testing. Android text field context-menu insertion is not the same as the explicit Paste action.
- SFTP sessions: directory browsing, bounded UTF-8 previews (64 KiB), explicit Android Storage Access Framework upload/download (8 MiB per file), transfer progress, size/mtime recheck for downloads, exclusive remote temporary creation and non-overwriting standard SFTP rename on compliant servers. No delete/rename UI. No general storage permission or app-owned plaintext disk staging. Save-provider failures may leave a partial local document; interrupted uploads may leave a uniquely named .part file. Cancellation closes the session; server-side atomic rename guarantees vary. Non-UTF-8 and unsafe names are skipped visibly.
- Official Shellumi 256px hover logo copied from existing resources.
- Foreground-only sessions; Hosts navigation keeps tabs alive but leaving the activity closes all sessions except for an explicit document-picker grace period of at most two minutes (no foreground service), including rotation. No background service, automatic reconnect or session persistence. Socket shutdown interrupts active I/O on close; DNS resolution and TCP connection cancellation may still be delayed; IME behavior, wide-character geometry, selection, cursor shape and scrolling performance are not yet verified.
- UI hides terminal input by default; no clipboard automation or recording. FLAG_SECURE discourages screenshots. Kotlin password strings and temporary copies made by the runtime cannot be guaranteed zeroized; mutable buffers are cleared best-effort. No raw network errors, passwords or terminal output are logged.

## Verification

Run bash scripts/verify.sh to format-check, lint and run Rust tests, build JNI, run Android unit tests, lint and build APK. Run gradle :app:connectedDebugAndroidTest on an emulator or device. Android CI runs automatically on every push to `android-client` (all paths), and can also be started manually when GitHub makes workflow dispatch available. In [Actions](https://github.com/MJKhaani/Shellumi/actions/workflows/android-alpha.yml?query=branch%3Aandroid-client), select a run and download `shellumi-android-debug` under Artifacts. The ZIP contains `app-debug.apk`, SHA256SUMS and BUILD-INFO.txt; artifacts are retained for 30 days. The artifact is uploaded after APK packaging/signature checks but before subsequent test and lint gates, so check the full workflow conclusion. GitHub builds the tip of each push; push commits individually if you want a build for each one. Debug signing is not a production release signature; separate hosted runners may generate different debug keys, requiring uninstall/reinstall (which erases local app data). A persistent test signing key should be configured before relying on in-place upgrades. CI does not run physical-device instrumentation tests.

See [ROADMAP.md](ROADMAP.md) for missing features and separate core changes. Android-specific decisions and QA live here because the branch must not modify root docs.

## Device security unlock (0.0.10 vault preview)

The setup wizard offers an optional device-security unlock shortcut. Existing vaults can enable it on the password unlock screen, and disable it from Vaults or the locked screen. Enrollment requires a successful native vault-password/recovery-code unlock and an explicit Android authentication prompt. On Android 11+ the prompt supports Class 3 biometrics and device PIN/pattern/password; Android 8–10 use supported strong biometrics only. Weak face recognition is intentionally not accepted. The shortcut is scoped to the selected vault and Android device: an auth-per-use Android Keystore AES-GCM key encrypts the verified unlock material, binding it to the vault ID and current primary/recovery envelopes. The native engine still verifies that material on every unlock; no plaintext vault secret is persisted, and shortcut files are excluded from Android backup. Password/recovery rotation or Keystore invalidation requires removing and re-enrolling the shortcut. When device credentials are allowed, a biometric enrollment change alone does not necessarily invalidate the key. Background locking cancels pending prompts and fences stale callbacks. If an OEM authentication UI backgrounds the app, use the vault password and retry. No desktop schema or remote protocol changes. Physical-device biometric and PIN testing is required.
