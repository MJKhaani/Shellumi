# Device Trust, Host Keys & TLS

[Docs Home](../README.md) / [Security](README.md) / Device Trust

---

- **SSH Host-Key Verification:** Direct saved SSH terminals preflight the server using system OpenSSH with authentication mechanisms, connection reuse and forwarding disabled. An explicit first-contact approval is scoped to the displayed endpoint and SHA-256 fingerprint; OpenSSH performs the write. The separate credential subprocess uses `StrictHostKeyChecking=yes`. Changed keys are blocked and are never overwritten by Shellumi. Hashed entries, markers, revocations and system files remain OpenSSH’s responsibility.
- **RDP & VNC Certificate Pinning:** Untrusted TLS/VeNCrypt certificates trigger an interactive Trust-On-First-Use (TOFU) SHA-256 fingerprint confirmation dialog before completing connection setup.
- **Shellumi Server Device Identity:** Enrolled devices generate independent Ed25519 signing and X25519 key-agreement keys stored in the OS credential store, bound to `server_instance_id` and `server_vault_id`.
- **Command Execution Safety:** Subprocesses (`ssh`, `mosh`, `sftp`, `curl`) pass discrete argument vectors without shell evaluation, using `--` before target hostnames and piped stdin/askpass for secrets.
