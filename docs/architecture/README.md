# <img src="../../resources/icon_pack/icons/48/regular/infrastructure.png" width="26" height="26" alt="Architecture"> Architecture Documentation

[Docs Home](../README.md) / Architecture

Technical architecture of Shellumi's 8-crate Rust workspace, storage, connection engine, remote desktop stack, and platform integration.

---

| Document | Scope |
| :--- | :--- |
| [**Workspace & Crates**](workspace-and-crates.md) | 8-crate Cargo workspace, dependency graph, GPUI `0.2.2`, Turso, and Tokio |
| [**Terminal Engine ADR**](terminal-engine-adr.md) | `TERM-ARCH-01` evaluation of `alacritty_terminal` vs hardening `shellumi-terminal` |
| [**Application Lifecycle**](application-lifecycle.md) | Startup sequence, vault unlock, multi-window isolation, and background tasks |
| [**Connection Engine**](connection-engine.md) | `ConnectionOpRegistry`, `resolve_protocol_auth`, OpenSSH, Askpass, SFTP, and Mosh |
| [**Storage & Database**](storage-and-database.md) | Encrypted Turso SQLite, Schema 32 tables, migrations, and transaction safety |
| [**Credential Management**](credential-management.md) | `VaultCredentialStore`, OS backends, encrypted fallback, and credential journal |
| [**Vault Architecture**](vault-architecture.md) | Physical vault partitioning, `VaultManifest`, DEK wrapping, and rotation |
| [**Synchronization Engine**](synchronization-engine.md) | Local outbox, Google Drive DAG transport, and Shellumi Server CAS/WS engine |
| [**Remote Desktop Engine**](remote-desktop-engine.md) | `shellumi-rdp`, `shellumi-vnc`, `CanvasTransform`, resize coordinator, and limits |
| [**Platform Integration**](platform-integration.md) | Window chrome, `CREATE_NO_WINDOW`, desktop entries, data paths, and icon assets |

## Experimental WinRM foundation

`shellumi_core::winrm` owns the typed endpoint. HTTPS remains mandatory for the single anonymous
WS-Management Identify exchange used by the [CLI probe](../reference/cli.md#winrm-https-endpoint-check-experimental).
It does not read the host inventory, run a poller, accept credentials or create
a session. Neither RDP nor SSH transport state participates in this check.


The experimental Windows desktop session uses the distinct `winrm` stored
protocol and a GPUI command/output view hosted in a standard workspace session
tab. Core starts the system
Windows PowerShell bridge with no profile or interactive local console;
the fixed worker opens one Negotiate PSSession and forwards explicit commands only
to that runspace. HTTPS is the default, and an explicit HTTP profile uses
encrypted WS-Management messages without changing Windows trust policy. Rust passes the username and password on a private stdin
pipe, discards serialized request bytes after use, and classifies bounded
response frames. The saved host can allow an explicit one-attempt TLS exception from its Inspector.
The tab consumes the request before launching the worker; the bridge applies it
only to that exact HTTPS endpoint. There is no automatic transport downgrade;
redirects and proxies are disabled for both transports. Closing the tab or locking or
switching its vault fences the in-flight
session generation, clears credential inputs, and closes the worker. WinRM does not use terminal PTYs, RDP,
Quick Connect, or the resource polling engine.
