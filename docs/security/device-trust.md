# Device Trust, Host Keys & TLS

[Docs Home](../README.md) / [Security](README.md) / Device Trust

---

- **SSH Host-Key Verification:** Shellumi never disables `StrictHostKeyChecking` or bypasses `known_hosts`. Unknown or changed keys require explicit user decision; `Known Hosts` revocation verifies the original entry and refuses symlinks.
- **RDP & VNC Certificate Pinning:** Untrusted TLS/VeNCrypt certificates trigger an interactive Trust-On-First-Use (TOFU) SHA-256 fingerprint confirmation dialog before completing connection setup.
- **Shellumi Server Device Identity:** Enrolled devices generate independent Ed25519 signing and X25519 key-agreement keys stored in the OS credential store, bound to `server_instance_id` and `server_vault_id`.
- **Command Execution Safety:** Subprocesses (`ssh`, `mosh`, `sftp`, `curl`) pass discrete argument vectors without shell evaluation, using `--` before target hostnames and piped stdin/askpass for secrets.

## Background monitor boundaries

Terminal collection requires explicit device opt-in and an authorized saved SSH connection in the current unlocked vault. The initial collector uses fixed read-only Linux queries outside the interactive terminal. It cannot ask for a password, accept a new host key automatically, or relax verification. Reachability is a local ICMP check of saved direct-network destinations, not an authenticated check of the remote service. Enabling either setting does not discover addresses or scan a network.

Auto logo detection uses the same noninteracting SSH constraints and fixed operating system checks; it is independent of resource graphs. The OS response is treated as untrusted display metadata, restricted to bundled artwork. Only manual bundled-icon identifiers are portable.
