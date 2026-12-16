# <img src="../../resources/icon_pack/icons/48/regular/security_audit.png" width="26" height="26" alt="Security"> Security Architecture & Documentation

[Docs Home](../README.md) / Security

Authoritative security guarantees, cryptographic specifications, trust boundaries, and known limitations for Shellumi.

---

| Document | Scope |
| :--- | :--- |
| [**Threat Model**](threat-model.md) | System threat model, trust boundaries, and attack mitigations |
| [**Cryptography & Envelopes**](cryptography.md) | Argon2id KDF, AES-256-GCM DEK wrapping, Turso encryption, and AAD binding |
| [**Credential Storage**](credential-storage.md) | OS keychain backends, `VaultCredentialStore` ownership, and memory zeroization |
| [**Vault Isolation**](vault-isolation.md) | Physical database isolation, multi-window isolation, and fail-closed opening |
| [**Device Trust & Transport**](device-trust.md) | SSH host-key TOFU, RDP/VNC TLS pinning, Ed25519/X25519 enrollment |
| [**Recovery & Rotation**](recovery.md) | Recovery codes, `vault_rotation`, quarantine, and `credential_operations` recovery |
| [**Known Limitations**](known-limitations.md) | Open security boundaries, unverified runtime checks, and sync caveats |

## WinRM endpoint identification (Experimental)

The [WinRM CLI probe](../reference/cli.md#winrm-https-endpoint-check-experimental)
uses TLS 1.2 or greater and Rustls verification against native trust roots.
It rejects HTTP, redirects and URL credentials, and does not use the environment
proxy, authenticate, or print remote payloads. The request has a total timeout
and the response is bounded before XML parsing. There is no certificate or
hostname exception.


The Windows desktop WinRM session is separate from the probe. It launches
Windows PowerShell from the OS system directory and uses a fixed helper script
with explicit Negotiate authentication. HTTPS is the default and checks the
certificate chain, hostname, and revocation. A host can opt into displaying
a separate one-attempt exception button in its Inspector. Normal Connect
always verifies HTTPS. The preference is bound to the saved host and port;
it is not exported through portable inventory sync, and never changes system trust.
Using the separate button permits an intermediary
to impersonate the server; prefer trusting the appropriate CA instead.

Explicitly configured HTTP still requires encrypted WS-Management messages.
Windows decides whether its authentication/trust rules permit the connection;
the app never changes TrustedHosts or enables unencrypted traffic. HTTP gives
no TLS certificate validation, and no failure automatically downgrades HTTPS.
Redirects, credential delegation, and proxy use stay disabled.
The password
is supplied on the child's private input pipe for that connection only,
never on its command line or in its environment and logs. A host-specific
password explicitly saved in the personal vault is encrypted and bound to
that WinRM target and username; the app reopens the vault and rechecks the
saved host before using it. Monitoring uses a fixed read-only command on
the authenticated session only after opt-in. Commands entered in the window run in the authenticated remote session, not
in the local helper; output is bounded and not added to recordings.

## Separate SSH resource monitoring

The host's device-local setting or an explicit in-pane action can authorize
one persistent monitoring login for an eligible direct SSH target. An
in-pane authorization only applies to the current pane and unlocked vault
generation and is not saved with the host. Monitoring reuses only the
validated connection plan that launched the pane. Unknown or changed host
keys fail closed. The process cannot forward the agent, modify host trust,
prompt in the terminal, or reuse user SSH routing configuration. It may
use the targeted credential helper for an eligible saved credential, but
never sends those secrets to the terminal or logs. Cisco monitoring runs
fixed read-only CLI commands when the separate route is enabled.

## Cisco Discovery SSH trust

CDP reports supply candidate addresses, not trust. Multi-hop probes SSH keys
without the selected login and pauses at each layer for explicit selection.
Missing keys are saved only after confirmation, and changed keys are replaced
only when the previously saved and independently verified new fingerprints
still match the review. Changed keys cannot be bulk-approved, and revoked or
unsupported trust records remain blocked. Every CDP connection still uses
strict OpenSSH verification; it cannot forward the credential agent.

## Reading live shell history

The current Bash and Zsh hooks can send a bounded snapshot of their in-memory
history only on the user's explicit `shellumi-history` command or when the
shell's `SHELLUMI_LIVE_HISTORY` variable equals `1`. A snapshot may contain
secrets. These private frames are stripped before Shellumi's terminal recording
and collaboration output, and the contents are display-only pane state, not
vault data. The shell still sends them over its normal terminal stream; avoid
enabling the hook in third-party terminals or other environments that capture
raw output. Prompt and history frames are advisory, not proof of shell identity
and never authorize command execution.

## Reading saved SSH shell history

**Load saved host history** is explicit and display-only. The reader checks the
active pane and unlocked vault and reuses only that pane’s authenticated SSH
connection. It neither starts a new authentication flow nor sends keystrokes
to an interactive shell. Its fixed command reads a bounded tail of the default
Bash or Zsh history file. Contents may include secrets; they are not logged,
inserted in terminal output, added to recordings, shared, or synchronized.

## Proxmox and VMware Discovery HTTPS exception (Experimental)

The [Proxmox, vCenter and standalone ESXi Discovery forms](../user-guide/infrastructure.md#managed-discovery-experimental)
can opt out of server certificate and hostname verification for a single
explicit discovery attempt to the reviewed origin. For Proxmox, this can
include the same-origin TOTP continuation; the client never sends the original
password again. The exception is consumed at the start and is neither saved as a
preference nor reused on another attempt. This does not change the OS trust
store or other providers. An intermediary could intercept the management
credentials. Prefer trusting the management CA and using the certificate
hostname. HTTPS remains mandatory and redirects and proxies are disabled.
