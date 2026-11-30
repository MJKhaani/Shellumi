[Documentation Home](../README.md) > [Project](README.md) > **Roadmap**

# Engineering Roadmap

Shellumi has completed its foundational `v0.0.8-alpha` architecture (isolated encrypted vaults, multi-window GPUI workspace, unified inspector, SSH/SFTP, native VNC/RDP engines, Google Drive E2EE sync, and Shellumi Server E2EE client foundations). Historical implementation logs live in [CHANGELOG.md](../../CHANGELOG.md) and [Archive](../archive/README.md).

This roadmap tracks **forward-looking** priorities from the `v0.0.8-alpha` baseline onward.

## Settings redesign (incremental)

The first increment introduces terminal family/line-height preferences, category search and scoped reset. It does not complete the approved settings redesign. Track each remaining setting with a typed model, validation, persistence scope, effective value resolver, runtime consumer and tests. Never expose a placeholder control as functional.

| Area | Remaining work |
| --- | --- |
| Foundation | Separate application/device settings from encrypted vault policies; crash-safe migration, multi-window consistency, typed registry, search and reset per setting, error feedback. |
| General & appearance | Startup vault/screen, layout restoration, language, theme, fonts, scaling, density, sidebar, tray, login, accessibility and reduced motion. |
| Shortcuts & notifications | Full shortcut registry, rebinding and conflicts; connection, transfer, sync and security notification policies. |
| Connections | SSH/Mosh/Telnet/Serial/local defaults, keepalive, timeout, retry, proxy, secure inheritance; host-specific credentials and compatibility exceptions. |
| Terminal & shell integration | Color schemes, ANSI palette, padding, selection/paste policies, cursor and bell, tabs/panes, local autocomplete, shell-hook consent. |
| RDP & VNC | Independent resolution/scaling/input/capture, clipboard, audio, redirection, certificate and quality defaults; capability-gate unsupported options. |
| SFTP & editor | Transfer concurrency, conflict policy, integrity, atomic uploads, permissions, retry/resume, editor font/indentation/encoding/format and save conflicts. |
| Forwarding & workspaces | Loopback bind, explicit public binding, tunnel reconnect, layout and startup policy, snippet safety. |
| Security & vaults | Idle/sleep lock, credential status, recovery, vault policies and defaults, membership and device access, explicit destructive operations. |
| Synchronization | All-vault overview, Google Drive connect/disconnect/restore and independent consent, multi-server registry, enrollment, WebSocket and reconciliation state, sync history. |
| Recording & backup | Opt-in recording, retention, encrypted backups, recovery, import/export, setup wizard resume without destroying data. |
| Integrations & system | Capability-gated inventory and AI, diagnostics with redaction, About and optional update checks; no telemetry. |

## Near-Term (v0.0.x Stabilization)

1. **Interactive Platform Sign-Off (Windows & Linux):** Execute [Native Testing](../qa/native-testing.md) on physical/VM Windows and Linux desktops to clear `NOT TESTED` status for `PasswordVault`, `secret-tool`, askpass, and launcher behavior.
2. **Sync Identifier & Ordering Hardening:** Resolve the remaining object-identifier ordering and tombstone compaction items in [Known Issues](known-issues.md) and [Object Identifiers](../synchronization/object-identifiers.md).
3. **RDP Request-ID & Timeout Correlation:** Tighten `RemoteSessionKey` + request-ID correlation in `shellumi-rdp` and `shellumi-app` across rapid reconnect/resize cycles.
4. **Live Protocol & Server Testbed:** Add reproducible live-server test harnesses for `sshd`, `xrdp`, TigerVNC, and Shellumi Server integration.

## Medium-Term (v0.1.x Beta Readiness)

1. **Mosh Full Transport Integration:** Complete live `mosh-server` UDP SSP transport and roaming session recovery beyond current capability scaffolding.
2. **Team Epoch Rotation & Live Server QA:** Verify multi-client epoch rotation, member revocation, and encrypted collaboration relay against live Shellumi Server releases.
3. **CLI Secret Input Hardening:** Deprecate raw `--passphrase` CLI arguments in favor of stdin/prompt/fd input.
4. **Packaging & Auto-Update Polish:** Finalize signed macOS `.dmg` notarization, Windows MSI/winget packaging, and Linux `.deb`/AppImage distribution in `.github/workflows/release.yml`.

## Long-Term (Post-Desktop)

1. **Mobile Clients (iOS / Android):** Build native SwiftUI and Jetpack Compose frontends over portable `shellumi-core` bindings as evaluated in [Mobile Feasibility](mobile-feasibility.md).
2. **Independent Security Audit:** Commission external cryptographic and memory-safety review of vault envelopes, KDF parameters, and sync protocols.
