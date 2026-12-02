# Android alpha manual acceptance checklist

Record device model, Android version, ABI, build commit, build type, and pass/fail for each case. Use disposable test accounts and hosts; do not capture passwords, private keys, or terminal output containing secrets in bug reports.

| Area | Check | Expected |
| --- | --- | --- |
| Startup | Install fresh APK, launch offline, skip or enable device lock | Setup prompts once, inventory opens only after choice; no account required |
| Device lock | Enable on secured device, background app, return, cancel unlock, authenticate; use explicit Lock now; rotate | No access while locked, sessions closed; authenticate with OS credential; existing inventory retained |
| Inventory | Create empty parent/subgroup, move hosts, edit, search, delete, restart | Correct persistence; nonempty group deletion rejected |
| Group identities | Assign saved key to parent, connect child; override at host; opt out; delete assigned key | Nearest ancestor key, explicit override or manual credentials; unavailable key must not silently fall back |
| Pin discovery | Connect with empty fingerprint | Fingerprint and negotiated key type appear; no authentication sent |
| Verified connection | Independently confirm fingerprint and reconnect with test password | Real remote PTY opens |
| Changed key | Use wrong fingerprint with disposable password | Explicit mismatch; no authentication |
| Private key | Select test key via document picker, authenticate | Connection opens with supported key; no saved secret |
| Identities | Import disposable key, save under a unique name, restart, select saved key, delete; try duplicate name | Key retained encrypted; passphrase requested; duplicate rejected; deletion removes reusable identity |
| Wrong credentials | Wrong password/passphrase | Connection fails; no fake connected state |
| Keyboard | Type spaces, Unicode, Enter, Ctrl+C, Tab, arrows, backspace | Remote shell receives correct input; test Gboard and hardware keyboard |
| Rendering | Run printf with ANSI colors, top, vim, clear | Live colors, cursor and alternate screen respond |
| Resize | Show/hide IME, rotate | PTY resizes on IME changes; current policy closes on activity stop/rotation |
| History | Produce >100 rows, open History | Recent history scrolls; no unbounded history |
| Paste | Use explicit Paste button and cancel, then confirm safe text | Cancel sends nothing; bracketed paste when enabled |
| Sessions | Open two different hosts, switch tabs, type unique text, close one | Only the selected session receives input; other tab remains connected; maximum six |
| SFTP | Choose SFTP files, navigate directories, preview a small text file, try a binary file | Real listing; UTF-8 preview; binary and large files rejected; no writes |
| Transfers | Upload a small test file under a new name, try same name again, download and compare hash, cancel picker, interrupt a transfer | Existing file unchanged on compliant server, content matches, progress visible; interruption may leave partial .part or local document; picker grace expires after two minutes |
| Lifecycle | Background, reconnect, network loss | Old session closes or reports failure; no automatic reconnect |
| Storage | Run instrumented HostStoreTest | AEAD rejects tamper; ciphertext differs on repeat write |
| Native build | Both arm64-v8a and x86_64 libraries packaged | APK contains real JNI libraries; verify alignment separately |

For a compiled multi-session baseline, CI run 46778981953 contains a debug APK; formatting failed after APK upload and tests. Transfer/identity baseline v0.0.4-alpha is available from run 46780721461; packaging and tests passed, formatting failed. Group/setup changes require a fresh build. Build the integration branch ci/android-build until the separately authored core portability fix is merged. A new CI-generated debug APK may be signed with a different ephemeral debug certificate; back up test data before uninstalling any incompatible previous debug build. Never uninstall a production vault to work around a signature mismatch.

Current limitations: no background persistence, six foreground sessions, no desktop vault/sync, bounded SFTP transfers, no RDP/VNC, no release signing. This checklist is not a test result.
