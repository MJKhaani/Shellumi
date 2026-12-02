# Shellumi Android — initial implementation

Independent installable Android app. All Android work on branch android-client is confined to this directory. The desktop workspace and packaging/mobile/android prototype are read-only. Native Android UI (Kotlin/Jetpack Compose) follows the repository's existing mobile feasibility decision; networking and terminal emulation remain Rust. No webview, cloud account, or telemetry.

## Build

Prerequisites: JDK 17, Gradle 8.9, Android SDK platform 35, Android NDK r28 or newer, Rust stable, cargo-ndk. On a clean checkout install cargo-ndk with cargo install cargo-ndk --locked. Set ANDROID_NDK_HOME to the installed NDK and ANDROID_HOME to the SDK. Then:

```sh
cd android
bash scripts/build-native.sh
gradle :app:assembleDebug
adb install -r app/build/outputs/apk/debug/app-debug.apk
```

Open android/ in Android Studio after building native libraries. Minimum Android API 26; arm64-v8a and x86_64. Gradle wrapper, dependency locks and signed release are not provided yet. Do not ship until dependency audit, reproducible builds and 16 KiB native alignment are verified. No APK has been built or tested for this increment.

## Initial functionality (source implemented; not verified)

- Native installable launcher, local host CRUD, flat group labels and search.
- Encrypted device-local inventory: Android Keystore AES-256-GCM, versioned authenticated envelope, AtomicFile, no Android backup, no saved passwords. This is NOT a desktop-compatible vault or password-gated vault. Android Keystore availability/hardware level is device-dependent; no biometric gate is claimed.
- Quick connect using shared Rust destination validation; direct TCP SSH transport with Rust ssh2/libssh2; explicit SHA256 fingerprint pin before password authentication. Blank fingerprint discovers the key and refuses authentication; mismatch refuses authentication. Independently compare the fingerprint (e.g. console ssh-keygen -lf /etc/ssh/ssh_host_ed25519_key.pub; verify the actual negotiated host-key type) before entering it. The app does not silently trust or replace a pin.
- One active remote PTY shell, shared shellumi-terminal VT parser, plain-text screen projection, input/Enter and accessory keys, resize requests, protocol replies, bounded input queue and cancellation.
- Foreground-only sessions; leaving the activity requests disconnect, including rotation. No background service, automatic reconnect or session persistence. DNS and blocking handshake cancellation is not immediate; input is buffered until Send, not a fully interactive IME.
- UI hides terminal input by default; no clipboard automation or recording. FLAG_SECURE discourages screenshots. Kotlin password strings cannot be guaranteed zeroized; byte buffers are cleared best-effort. No raw network errors, passwords or terminal output are logged.

## Verification

Run bash scripts/verify.sh to format-check, lint and run Rust tests, build JNI, run Android unit tests, lint and build APK. Run gradle :app:connectedDebugAndroidTest on an emulator or device. Existing GitHub Actions only triggers for main or pull requests to main; a dedicated workflow under .github/workflows would violate branch isolation. No build/test results are claimed. Initial Rust formatting and strict lint compliance have not yet been checked; the verification script is a required gate, not evidence of a passing build.

See [ROADMAP.md](ROADMAP.md) for missing features and separate core changes. Android-specific decisions and QA live here because the branch must not modify root docs.
