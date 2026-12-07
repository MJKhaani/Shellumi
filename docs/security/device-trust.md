# Device Trust, Host Keys & TLS

[Docs Home](../README.md) / [Security](README.md) / Device Trust

---

- **SSH Host-Key Verification:** Direct saved SSH terminals preflight the server using system OpenSSH with authentication mechanisms, connection reuse and forwarding disabled. An explicit first-contact approval is scoped to the displayed endpoint and SHA-256 fingerprint; OpenSSH performs the write after an exact second-probe challenge match. Unsupported layouts and conflicting keys fail closed; an approved compatibility retry does not confer trust. The separate credential subprocess uses `StrictHostKeyChecking=yes`. Changed keys block the connection by default. After independent verification and explicit approval, Shellumi can stage a replacement for a single literal matching entry in the ordinary per-user file. It rechecks the presented SHA-256 pin and ordinary OpenSSH policy before login; it never bypasses revocation or disables strict verification. Hashed, multi-host, ambiguous, or system-managed entries cannot be replaced in the app.
- **RDP & VNC Certificate Pinning:** Untrusted TLS/VeNCrypt certificates trigger an interactive Trust-On-First-Use (TOFU) SHA-256 fingerprint confirmation dialog before completing connection setup.
- **Shellumi Server Device Identity:** Enrolled devices generate independent Ed25519 signing and X25519 key-agreement keys stored in the OS credential store, bound to `server_instance_id` and `server_vault_id`.
- **Command Execution Safety:** Subprocesses (`ssh`, `mosh`, `sftp`, `curl`) pass discrete argument vectors without shell evaluation, using `--` before target hostnames and piped stdin/askpass for secrets.

## Background monitor boundaries

Terminal collection requires explicit device opt-in and an authorized saved SSH connection in the current unlocked vault. Collectors use fixed read-only commands outside the interactive terminal. For eligible direct Unix-client sessions, they reuse a per-pane OpenSSH control socket in an owner-only temporary directory, without receiving the password or keychain reference. The control socket cannot outlive the foreground SSH connection and the passenger cannot fall back to another network login. Side probes for logo and resource data share a per-terminal gate; if the server denies an extra SSH channel, both stop for that terminal without replaying credentials or writing to the foreground shell. Neither monitor can start a password prompt, trust an unknown host key, or relax verification. Reachability is a local ICMP check of saved direct-network destinations, not an authenticated check of the remote service. Enabling either setting does not discover addresses or scan a network.

Auto logo detection uses the same noninteracting SSH constraints and fixed operating system checks; it is independent of resource graphs. The OS response is treated as untrusted display metadata, restricted to bundled artwork. Only manual bundled-icon identifiers are portable.
