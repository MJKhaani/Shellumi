# Canonical Feature Matrix (current `v0.0.1-alpha` series)

[Docs Home](../README.md) / [Reference](README.md) / Feature Matrix

---

Implementation completeness and verification evidence are tracked **independently**:

- **Implementation Status:** `Implemented`, `Partial`, `Experimental`, `Planned`, `Unsupported`, `Deprecated`
- **Verification Indicators:** `Unit tested`, `Integration tested`, `CI verified`, `Native GUI verified`, `Live protocol verified`, `Not tested`

| Feature | Status | Platforms | Modes | Source | Verification | Known Limitations | Docs |
| :--- | :--- | :--- | :--- | :--- | :--- | :--- | :--- |
| **Desktop GUI (GPUI 0.2.2)** | Implemented | macOS, Linux, Windows | All | `shellumi-app` | CI verified; Native GUI verified (macOS); Not tested (Win/Linux GUI) | Win/Linux interactive GUI not run on native hosts | [App Interface](../user-guide/application-interface.md) |
| **Setup Wizard** | Implemented | macOS, Linux, Windows | All | `ui/setup_wizard_window.rs` | Integration coverage; native Personalize step pending acceptance | Device-local app and terminal previews and optional legacy SSHv2; live Google Drive restore needs real account | [First Launch](../getting-started/first-launch.md) |
| **Hosts, Groups & Unified Inspector** | Implemented | macOS, Linux, Windows | All | `ui/inspector/`, `actions/hosts.rs` | Unit tested; Integration tested; CI verified | Searchable group picker and inline credential creation. Group browsing includes descendants in Grid, List, and the inspector; Drive preflight refuses incompatible snapshots before upload. Durable group UUIDs and atomic graph merge exist; new experimental shared Server vaults support nested groups and Windows group identities; native acceptance and legacy vault migration pending; bulk edit & rich import preview minimal | [Hosts & Groups](../user-guide/hosts-and-groups.md) |
| **Host monitoring** | Experimental | macOS, Linux, Windows | Linux/macOS hosts over direct SSH; ICMP on saved direct-network hosts | `terminal_resources.rs`, `host_reachability.rs` | Real macOS host acceptance pending | Device opt-in; Cisco IOS and IOS XE resources paused, Windows/RDP host metrics and custom commands not implemented | [Monitoring settings](../user-guide/settings.md#monitoring) |
| **Vault-backed host passwords** | Experimental / local only | macOS, Linux, Windows | Personal default vault; RDP/VNC only | `host_password.rs`, Host Inspector | Authenticated storage and resolver fixture; native two-device use not supported | Opt-in. Not exported or synchronized; legacy device credentials retained | [Credential storage](../security/credential-storage.md) |
| **Identities & OS Keychain** | Implemented | macOS, Linux, Windows | All | `shellumi-core::credential`, `actions/identities.rs` | Unit tested; Integration tested; CI verified | Win/Linux native daemon runtime `Not tested` | [Identities](../user-guide/identities-and-keychain.md) |
| **SSH & Askpass** | Implemented | macOS, Linux, Windows | All | `connection.rs`, `askpass.rs`, `ssh_trust.rs` | First-use parser and isolated probe argument tests; native prompt acceptance not yet verified | New prompt covers direct saved SSH sessions; system OpenSSH required | [Terminal](../user-guide/terminal.md) |
| **Terminal Emulator & Splits** | Implemented | macOS, Linux, Windows | All | `shellumi-terminal` | Unit tested; Native GUI verified (macOS) | Windows ConPTY interactive runtime `Not tested` | [Terminal](../user-guide/terminal.md) |
| **SFTP Dual-Pane Browser** | Implemented | macOS, Linux, Windows | All | `shellumi-core::sftp`, `sftp_ui/` | Unit tested (31/31); Live protocol verified (macOS `sshd` opt-in) | Non-OpenSSH without `posix-rename` may refuse overwrite | [SFTP](../user-guide/sftp.md) |
| **Mosh** | Partial | macOS, Linux, Windows | All | `actions/terminal.rs`, `shellumi-core` | Unit tested (askpass error + escaping) | Requires external `mosh`; live server `Not tested` | [Terminal](../user-guide/terminal.md) |
| **Telnet & Serial** | Experimental | macOS, Linux, Windows | All | `actions/terminal.rs`, `shellumi-core` | Unit tested (config/validation) | Telnet unencrypted; Serial uses `screen`; live hw `Not tested` | [Terminal](../user-guide/terminal.md) |
| **Port Forwarding Tunnels** | Implemented | macOS, Linux, Windows | All | `actions/tunnels.rs`, `ui/inspector/tunnel.rs` | Unit tested; CI verified | Relies on system `ssh`; no live traffic telemetry | [Port Forwarding](../user-guide/port-forwarding.md) |
| **RDP (IronRDP)** | Implemented | macOS, Linux, Windows | All | `shellumi-rdp`, `actions/remote_desktop.rs` | Unit tested; Integration tested; CI verified | Mouse interaction reported working on macOS x86_64; full native pixel readback, live resize, keyboard and measured performance acceptance pending; no request-ID ack | [Remote Desktop](../user-guide/remote-desktop.md) |
| **Modern RDP Engine** | Planned | macOS, Linux, Windows | All | [Roadmap](../project/roadmap.md) | Not tested | EGFX, negotiated codecs, native decode and efficient texture path not implemented by this roadmap entry | [Roadmap](../project/roadmap.md) |
| **WinRM HTTPS endpoint probe** | Experimental | macOS, Linux, Windows | Explicit CLI probe | `shellumi-core::winrm` | Live Windows listener not tested | No authentication, PowerShell session, or Windows metrics | [CLI](cli.md#winrm-https-endpoint-check-experimental) |
| **WinRM PowerShell sessions** | Experimental | Windows | Saved desktop host | `shellumi_core::winrm::session`, WinRM window | Live host acceptance not tested | HTTPS /wsman, explicit account password prompt. No PTY, saved password, metrics, or non-Windows client. | [Hosts & Groups](../user-guide/hosts-and-groups.md#winrm-powershell-experimental) |
| **VNC (RFB)** | Implemented | macOS, Linux, Windows | All | `shellumi-vnc`, `actions/remote_desktop.rs` | Unit tested; Integration tested (mock RFB + fuzz); CI verified | Native GPUI pixel readback and live external VNC servers `Not tested` | [Remote Desktop](../user-guide/remote-desktop.md) |
| **Snippets & Workspaces** | Implemented | macOS, Linux, Windows | All | `actions/{snippets,workspaces}.rs` | Unit tested; CI verified | Workspaces launch new sessions, not remote processes | [Snippets](../user-guide/snippets.md) |
| **Session Recording** | Implemented | macOS, Linux, Windows | All | `shellumi-terminal`, `actions/recordings.rs` | Unit tested; CI verified | Redaction is best-effort | [Session Recording](../user-guide/session-recording.md) |
| **Encrypted Multi-Vaults & Rotation** | Implemented | macOS, Linux, Windows | All | `shellumi-storage`, `vault_rotation.rs` | Unit tested; Integration tested (crash-recovery); CI verified | — | [Vaults](../user-guide/vaults.md) |
| **Google Drive Sync** | Partial | macOS, Linux, Windows | Drive | `shellumi-core::sync`, `actions/sync.rs` | Integration tested (controlled HTTP DAG fixture) | Manual sync experimental; automatic scheduler not wired; live Google Drive account `Not tested`; `"desktop-app"` fallback ID | [Google Drive](../synchronization/google-drive.md) |
| **Shellumi Server Sync & Collab** | Partial | macOS, Linux, Windows | Server | `shellumi-storage::server_sync`, `actions/server_sync.rs` | Integration tested (controlled server/sync fixtures) | Live deployed server E2E & team epoch rotation gated | [Shellumi Server](../synchronization/shellumi-server.md) |
| **Infrastructure & Ansible** | Partial | macOS, Linux, Windows | All | `shellumi-core::infrastructure` | Unit tested; CI verified | Live cloud API polling (AWS/Azure/DO) `Planned` | [Infrastructure](../user-guide/infrastructure.md) |
| **Mobile Apps** | Unsupported | iOS, Android | — | `shellumi-core` FFI models only | Unit tested (FFI header/layout models) | Prototype/feasibility only; no released mobile app | [Mobile Feasibility](../project/mobile-feasibility.md) |

Stable team vault creation in Desktop is **Experimental / Partial**: explicit
new owner-device setup with encrypted journal and authenticated readback;
typed shared RDP host, Password identity and nested group authoring with revision checks.
