# Shellumi Android — development alpha

Independent installable Android app. All Android work on branch android-client is confined to this directory. The desktop workspace and packaging/mobile/android prototype are read-only. Native Android UI (Kotlin/Jetpack Compose) follows the repository's existing mobile feasibility decision; networking and terminal emulation remain Rust. No webview, cloud account, or telemetry.

## Build

The Android-only source branch intentionally does not contain shared terminal portability changes. Until `core/android-portability` is reviewed and merged into the common base, check out the integration branch `ci/android-build` for building and testing. It contains the Android source plus the separately authored core patch and CI workflow. Android-only development continues on `android-client`.

Prerequisites: JDK 17, Gradle 8.9, Android SDK platform 35, Android NDK r28 or newer, Rust stable, cargo-ndk. On a clean checkout install cargo-ndk with `cargo install cargo-ndk --version 4.1.2 --locked`. Set ANDROID_NDK_HOME to the installed NDK and ANDROID_HOME to the SDK. Then:

```sh
cd android
bash scripts/build-native.sh
gradle :app:assembleDebug
adb install -r app/build/outputs/apk/debug/app-debug.apk
```

Open android/ in Android Studio after building native libraries. Minimum Android API 26; arm64-v8a and x86_64. Gradle wrapper, dependency locks and signed release are not provided yet. Do not ship until dependency audit, reproducible builds and 16 KiB native alignment are verified. The v0.0.4-alpha integration APK (run 46780721461, artifact 15556573873) compiled for both ABIs and passed Android unit tests/lint and six native tests; its overall workflow failed the Rust formatting gate. Exact rustfmt suggestions from that run have been applied to unchanged native source; verification remains pending. This v0.0.5-alpha group/identity increment has not yet been compiled or device-tested.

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

Run bash scripts/verify.sh to format-check, lint and run Rust tests, build JNI, run Android unit tests, lint and build APK. Run gradle :app:connectedDebugAndroidTest on an emulator or device. Android CI runs from the separate ci/android-build branch; the Android source branch has no workflow changes. No build/test results are claimed. Initial Rust formatting and strict lint compliance have not yet been checked; the verification script is a required gate, not evidence of a passing build.

See [ROADMAP.md](ROADMAP.md) for missing features and separate core changes. Android-specific decisions and QA live here because the branch must not modify root docs.
