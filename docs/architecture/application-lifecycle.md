# Application Lifecycle

[Docs Home](../README.md) / [Architecture](README.md) / Application Lifecycle

---

## Startup Sequence (`crates/shellumi-app/src/main.rs`)

```mermaid
flowchart TD
    Start["main()"] --> Askpass{"SHELLUMI_ASKPASS_MODE == 1?"}
    Askpass -->|Yes| RunAskpass["Execute piped SSH askpass helper & exit"]
    Askpass -->|No| Logging["Init tracing logging (dev.shellumi.app)"]
    Logging --> Migration["Check MigrationEngine (legacy shellumi.db -> vaults/)"]
    Migration --> Recovery["Check interrupted vault_rotation / quarantine recovery"]
    Recovery --> GPUI["Start GPUI Application & bind OS keystrokes"]
    GPUI --> Window["Open main Shellumi window (1440x900 centered)"]
    Window --> Wizard{"vaults/default.db exists?"}
    Wizard -->|No| ShowWizard["Open Setup Wizard"]
    Wizard -->|Yes| LoadVault["Unlock / Load active vault via background_executor()"]
```

## Runtime Threading & Multi-Window Isolation

- **UI Thread (GPUI):** Renders views at 60/120 FPS. Database I/O, cryptography, and network operations never block the main UI thread.
- **Background Executors:** `cx.background_executor()` spawns async tasks running single-threaded or multi-threaded `tokio` runtimes (`features = ["rt", "rt-multi-thread"]`).
- **Multi-Window Vault Binding:** `open_vault_in_new_window` (`Cmd+Shift+N` / `Ctrl+Shift+N`) opens independent `Shellumi` root views in the same process, each bound to its own `active_vault_id`, host list, `InspectorCoordinator`, `ConnectionOpRegistry`, and WebSocket notification subscription.

## Wizard appearance preferences

The native Personalize page holds only an in-memory draft. First-time setup starts in Follow system. Application previews scope semantic theme rendering to the wizard window, including deferred child controls; previews do not write settings or switch other windows. Terminal palette previews remain independent. Finalization merges explicit changes into the existing device settings after vault verification and before committing the setup completion checkpoint. No vault schema, recovery artifact, or sync format changes.

### Live shell history

Opt-in Bash/Zsh hooks send bounded advisory snapshots from the running shell.
The terminal strips each private history frame from PTY output before screen
parsing, recording or collaboration forwarding. The snapshot stays in pane
memory, scoped to the latest shell prompt identifier; changing shell context
or closing the session clears it. The desktop History panel checks the active
unlocked vault before displaying it. No extra SSH channel or PTY input is used
to request the live list. The saved-host history reader is an independent
fallback.

### Optional monitor lifecycles

Wizard previews are deterministic UI samples and never invoke a collector. The terminal bar renders live data only from a matching, authorized saved SSH host in the active unlocked vault. Each eligible pane in the visible tab owns an independent polling task and history keyed by pane ID; changing focus within the split does not reset another pane’s history. Scope changes and pane disposal cancel the relevant task; switching tabs stops probes in the hidden tab. Opacity and the terminal-tools sidebar are presentation only and do not affect collection or PTY input. Collection happens independently of the terminal byte stream. On macOS and Linux clients, supported direct, saved SSH sessions can service separate command channels through a private OpenSSH control socket. Logo detection, resource sampling, and an explicit **Load saved host history** serialize auxiliary requests per terminal. The history reader never falls back to opening a new connection, pipes a bounded response separately from PTY output, and releases the result on panel, pane, or vault changes. An additional-channel refusal stops shared-channel requests for that terminal. The separate per-host metrics setting owns a persistent direct OpenSSH child and one remote shell channel for the life of the visible monitoring scope. Samples use a bounded command/response exchange on that channel. Login uses strict host-key checking and no multiplexing, forwarding, interactive prompts or changes to trust. A timed-out or disconnected channel is discarded and can reconnect with backoff; scope cancellation closes only the monitoring child. It reuses only the prepared saved identity and credential helper for that target and stops after a trust or authentication failure. History and logo detection keep their existing independent policies. Private OpenSSH control sockets are unavailable on Windows clients, regardless of the target OS. For a saved direct pane already configured for eligible unattended sign-in, the resource row can explicitly authorize a separate monitor for only that pane and its current vault generation. It uses the same foreground-approved route snapshot, not a newly resolved identity. No additional login runs unless that action or the saved host setting permits it. For recognized Cisco hosts the separate route runs an isolated CLI, uses show version to select fixed IOS, IOS XE or NX-OS reports, and polls no more often than every 30 seconds. The Hosts inventory presents opt-in, bounded ICMP results on the existing host icon while that inventory is visible. A fresh reply enables a short recurring double pulse around the actual logo. The existing inventory tick starts the pulses without changing ICMP cadence; the painter stops frame requests between bursts and when clipped or unfocused. Both monitors discard stale results after vault, host or UI context changes. No samples are persisted in the vault or included in sync.

## Vault-backed login passwords

The active encrypted personal vault can store supported host and reusable identity passwords regardless of whether its normal Drive sync is enabled. Storage binds the envelope to the owning vault and authorized destination and commits it with the record in one transaction. Connection workers resolve it from the unlocked vault. The OS credential store can remember vault unlock material; retired host login passwords are not consulted or migrated. Server-bound replicas use their separate shared-vault authorization path.


### Floating session tools

Terminal and remote desktop use the same GPUI `shellumi-ui` side-panel surface. The panel is positioned over its viewport, not inserted into the flex layout, so opening it does not change PTY dimensions, framebuffer mapping, the layout epoch, or RDP dynamic resize. The panel occludes only its own bounds; focus transfers from remote capture to local controls on open. A click on the exposed terminal or desktop dismisses the panel without consuming the canvas click. Terminal tool visibility belongs to its session tab and is discarded when the tab closes; opening a new session does not reopen it. Remote desktop tools are tab-scoped, and their flat telemetry list reads existing protocol measurements without creating a new sampler or duplicating the Session Inspector.
