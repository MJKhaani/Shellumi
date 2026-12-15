[Documentation Home](../README.md) > [Project](README.md) > **Roadmap**

# Engineering Roadmap

Shellumi has completed its foundational `v0.0.8-alpha` architecture (isolated encrypted vaults, multi-window GPUI workspace, unified inspector, SSH/SFTP, native VNC/RDP engines, Google Drive E2EE sync, and Shellumi Server E2EE client foundations). Historical implementation logs live in [CHANGELOG.md](../../CHANGELOG.md) and [Archive](../archive/README.md).

This roadmap tracks **forward-looking** priorities from the historical `v0.0.8-alpha` architecture baseline onward. The current release series was reset to `v0.0.1-alpha`; see [Verification Status](../qa/verification-status.md) for current evidence.

## Release Candidate stabilization

Use the [Release Candidate checklist](../qa/release-candidate-checklist.md) as the go/no-go gate for the first desktop RC. Freeze the supported feature scope, resolve safety and data-integrity blockers, and collect release-build native and live-server evidence. Planned or experimental features outside the agreed RC scope must be explicitly labeled or safely disabled. Do not count CI alone as native sign-off.

## Next-release development track

The `next-release` branch starts from the group integrity and CI correction. See the [manual acceptance checklist](../qa/next-release-manual-acceptance.md) for development-build testing. Complete the following release gates before tagging a new alpha:

| Gate | Implementation / acceptance |
| --- | --- |
| Group portability | Versioned stable group IDs, parent graph validation, separate SSH/RDP identity resolution, atomic migrations and restore; graph validation, durable schema-34 group UUIDs, storage export and atomic non-destructive graph merge added; production integration pending. |
| Server synchronization | Negotiate group graph capability, journal every create/edit/move/rename/delete, handle replay, parent and identity dependencies, tombstones and concurrent conflicts. |
| Google Drive / wizard | Authenticated local group inventory backup/restore added with safe identity and startup snippet remapping; flat snapshot identity and startup snippet remapping added, SQL import centralized in a transaction and wizard restore uses authenticated normalized records without retrying writes. Wider linked entity support, extended cloud groups, manifest/keychain crash recovery and mixed-client integration pending. |
| Sync hardening | Resolve SYNC-001 through SYNC-006, persisted scheduling, device IDs, conflict/credential cleanup and real two-device tests. |
| Native acceptance | Exercise group navigation, identity override, SSH/SFTP/RDP/VNC, wizard resume, Windows window chrome, and packaging across platforms. |
| App updater | Explicit About release discovery, optional pinned-key signed publication and bounded verified download staging added; configure and validate signing infrastructure, persistent channel and opt-in startup checks implemented, re-verification before manual handoff added; experimental Windows portable side-by-side installation and relaunch after normal exit added; native validation, startup health/rollback, shortcut management and macOS/Linux installation remain pending. See [Update signing](../development/update-signing.md). Windows ZIP, macOS DMG/app bundle and Linux package-manager installs require distinct adapters. |
| Release gate | Full CI, docs verification, native acceptance, no moving existing tags. |

The updater must not request elevation automatically or overwrite package-managed installations. Windows experimental installation is explicitly opt-in and requires a pinned signing key and signed package. Keep it disabled in production until native acceptance; do not enable unattended installation or package-manager elevation.

## Portable SSH private keys (planned)

Keychain review only links a local file or remembers an ignore decision. The next increment needs a versioned, vault-bound encrypted private-key record and a safe database upgrade. Keep the public fingerprint and stable identity ID authenticated with the encrypted record; old readers must reject the new credential-bearing backup format rather than silently omit keys.

Start with explicitly selected software OpenSSH keys in personal vaults, manual encrypted credential backup and restore, and a direct saved SSH session on a fresh device with the original file absent. OpenSSH may read an owner-private temporary copy only if it is independently encrypted, including when the original lacks a passphrase. Never persist plaintext or record its passphrase. Ship shared vault support only when capability negotiation, enrolled-device authorization, explicit sharing consent and shared SSH launch are tested end to end. Agent-only and hardware-backed private material stays local.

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

## Modern RDP Engine (planned; separate graphics milestone)

**Goal:** Retain the Rust/IronRDP protocol architecture while making interactive RDP graphics efficient across macOS, Windows and Linux. The current release build was reported substantially faster than the unoptimized development build on a 1080p LAN session; the actual decode, transfer and presentation bottlenecks still require profiling.

- Establish reproducible release-build baselines: same Windows host, resolution, workload and LAN conditions; measure negotiated codecs, update throughput, CPU/GPU utilization, memory, bytes on wire, queue depth, frame preparation/presentation and input-to-visible-response latency. Compare against a mature RDP client.
- Evaluate a coherent, pinned IronRDP dependency upgrade and modern MS-RDPEGFX integration, AVC420/AVC444 (H.264), surface/caching and frame acknowledgements where supported by negotiated capabilities. Verify upstream bulk-compression/reactivation fixes before enabling compression; retain compatibility fallback and regression tests for login, resize and reconnect.
- Implement capability-negotiated decoder abstraction: VideoToolbox on macOS, Media Foundation on Windows, VA-API (or supported alternatives) on Linux. Probe actual hardware availability, handle decoder failure and keep a software/legacy graphics fallback. Validate licensing, deployment and platform support; these are proposed integrations, not existing capabilities.
- Minimize full-frame copies, use reusable bounded buffers, damage-aware texture updates where GPUI permits, off-thread image preparation and independent cursor rendering. Preserve frame order, transport identity, input responsiveness and first-frame readiness.
- Add explicit graphics-quality/capability controls, honest diagnostics and adaptive behavior only after measurement. Keep TLS/NLA, certificate pinning, input fences and peripheral security intact.
- Acceptance: real Windows RDP sessions on all supported desktop OS/architectures, 1080p and 4K active workloads, legacy server fallback, hardware unavailable/failure paths, reconnect/resize, multi-tab and long-running stability. Target 30–60 updates/s during suitable continuous-motion workloads and low input-to-visible-response latency; record measured results, not fabricated FPS or guarantees for idle desktops.

**Sequencing:** Profile and stabilize the existing release engine for RC. The modern engine is a separate post-stabilization milestone by default, not a prerequisite if existing RDP meets the agreed functional and performance acceptance gates. Reassess if those gates cannot be met. No dependency or protocol change is authorized by this roadmap entry alone.

## Medium-Term (v0.1.x Beta Readiness)

1. **Mosh Full Transport Integration:** Complete live `mosh-server` UDP SSP transport and roaming session recovery beyond current capability scaffolding.
2. **Team Epoch Rotation & Live Server QA:** Verify multi-client epoch rotation, member revocation, and encrypted collaboration relay against live Shellumi Server releases.
3. **CLI Secret Input Hardening:** Deprecate raw `--passphrase` CLI arguments in favor of stdin/prompt/fd input.
4. **Packaging & Auto-Update Polish:** Finalize signed macOS `.dmg` notarization, Windows MSI/winget packaging, and Linux `.deb`/AppImage distribution in `.github/workflows/release.yml`.

## Long-Term (Post-Desktop)

1. **Mobile Clients (iOS / Android):** Build native SwiftUI and Jetpack Compose frontends over portable `shellumi-core` bindings as evaluated in [Mobile Feasibility](mobile-feasibility.md).
2. **Independent Security Audit:** Commission external cryptographic and memory-safety review of vault envelopes, KDF parameters, and sync protocols.

## On-premises host discovery

The [Discovery development branch design](../architecture/connection-engine.md#on-premises-host-discovery-development-branch)
covers Cisco CDP, standalone ESXi, vCenter, and Proxmox. The development
branch adds live readers, GPUI preview and atomic import into an unlocked
vault without active cloud synchronization. Next: verify on real supported
provider versions and OSes, exercise vCenter re-import after migration,
and add a compatible cloud-vault import path. Imported groups never reuse
the virtualization management account for guest access.
