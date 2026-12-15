# Remote Desktop Engine (RDP & VNC)

[Docs Home](../README.md) / [Architecture](README.md) / Remote Desktop Engine

---

Shellumi's remote desktop subsystem is composed of three UI-independent protocol crates (`shellumi-remote-desktop`, `shellumi-vnc`, `shellumi-rdp`) driven by `shellumi-app` (`actions/remote_desktop.rs`, `ui/remote_desktop_canvas.rs`, `ui/remote_desktop_session.rs`).

## Protocol Backends & Worker Lifecycle

Opening a saved host starts a vault-scoped credential lookup. The UI checks the operation against the originating vault, host revision, stable tab ID, and connection generation before starting a worker. An identity-supplied username replaces the host form's default when present. Saved passwords go directly to the attempt configuration. The masked input is used for session-only entry, and starting or canceling the attempt clears that input.

Transport connection and image availability are tracked separately. Frame events carry a transport epoch and are coalesced behind control events. For VNC, a handshake, empty update, or resize-only initial update does not publish a desktop image. GPUI scene submission of the first valid snapshot for the current transport enables desktop input. A 30-second transport deadline distinguishes missing image data from a visible canvas that has received an image and failed to submit it to the scene. The scene checkpoint does not measure native presentation. GPUI converts RGBA snapshots to BGRA for the sprite atlas and draws using the bounds supplied to its canvas paint callback. The measured viewport still drives input transforms and viewport-dependent resize requests.

Fixed RDP resolution presets can dispatch without a viewport measurement once the transport and negotiated display capability are eligible. Choosing a fixed preset disables automatic resizing and cancels queued automatic work. Match Viewport and automatic resize use current layout measurements.

```mermaid
flowchart LR
    UI["GPUI Canvas & Session Toolbar"] -->|"SessionCommand (async_channel)"| Worker["Tokio Protocol Worker (RDP / VNC)"]
    Worker -->|"SessionEvent (RemoteResize, FrameReady, ResizeFailed, DisplayControlCaps)"| UI
    Worker -->|"32-bit RGBA FramebufferSnapshot"| Canvas["GPUI RenderImage Blit"]
```

- **`shellumi-remote-desktop`:** Defines `RemoteInputController`, `RemoteInput`, `RemoteShortcut`, `SessionCommand`, `SessionEvent`, `FramebufferSnapshot`, `PanState`, `ReconnectPolicy`, and `SessionMetricsSnapshot`. Uses a bounded ordered coalescing command queue (coalescing adjacent `PointerMove` events without crossing critical button/key/wheel/shortcut barriers, plus out-of-band `Disconnect`) and a separate 1-slot `FrameReady` buffer so high-rate frames never starve control events.

  The coordinator allocates identity-bound recovery tickets and latches them while purging older queued input; the controller installs the returned ticket and remains frozen until a matching acknowledgement. A saturated policy transition or undeliverable current recovery/view-only acknowledgement requests disconnect. Ordinary RDP input is checked under the coordinator lock at admission to IronRDP's nonblocking sender. This is partial protection: downstream queued PDUs, release paths, VNC submission, reliable control delivery, timeout handling, and full transport identity enforcement remain open as described in [remote desktop acceptance](../qa/remote-desktop-acceptance.md).
- **`shellumi-vnc`:** Pure-Rust RFB 3.3/3.7/3.8 client with VncAuth DES challenge-response, ARD Diffie-Hellman auth, Raw/CopyRect/DesktopSize/Hextile/ZRLE/Tight decoders, decompression-bomb bounds, stateful held-button/wheel-pulse translation, typed shortcuts, Latin-1 `ClientCutText`/`ServerCutText` with bounded echo suppression, and runtime view-only enforcement.
- **`shellumi-rdp`:** Embedded `IronRDP` client with strict TLS/SHA-256 TOFU pinning, CredSSP/NLA, `MS-RDPEDISP` dynamic display control, `CLIPRDR` clipboard/file streaming with explicit `ExpectedResponseKind` state machine and private `0700` staging directories, static `RDPSND` and reliable `AUDIO_PLAYBACK_DVC` (`cpal`) audio output, `RDPDR` explicit-consent local drive redirection (read-only by default, cross-platform `ShellumiFsRdpdrBackend` on Windows), and `MS-RDPEAI` (`cpal`) microphone input (default off, `OpenReply` reflects actual capture start).
  Audio-only sessions negotiate an empty RDPDR device list for Windows compatibility. The companion has no filesystem backend and does not process device I/O. Authorized drives continue to use their separate backend.
  The transports use the same audio protocol processor. The first to deliver valid PCM owns the playback sink until it closes; the other transport cannot duplicate audio or shut down the active stream.
- RDP playback opens the local default device at its native CPAL sample format, rate, and channel count rather than requiring the endpoint to accept the negotiated remote 16-bit PCM shape. A bounded PCM pipeline converts rates and mono/stereo channels, inserts device-format silence on underrun, and reports playback active only after the device callback consumes a remote frame.
- Windows expects RDPSND to be registered before it starts RDPDR. When a folder was explicitly authorized but playback is off, Shellumi joins RDPSND with a no-op processor that offers no formats and never opens a speaker device. Playback remains disabled.

---

RDP applies the effective clipboard policy before registering the clipboard backend. CLIPRDR answers Monitor Ready with an empty format list and defers a peer’s early text offer until the initial list is acknowledged. Initialization never reads the local clipboard. Only the foreground window’s selected interactive desktop may publish a remote clipboard update to the OS. Runtime clipboard policy survives reconnects. Starting in view-only mode or entering it revokes drive and microphone permissions for subsequent attempts within the same session.

## Measured Canvas Geometry & Input Mapping

- **Canvas Sensor:** `ui/remote_desktop_canvas.rs` wraps the canvas in a `gpui::canvas` bounds sensor tagged with `app.layout_epoch`, storing `CanvasMeasurement { tab_id, layout_epoch, viewport }` only when bounds change.
- **Coordinate Mapping (`CanvasTransform`):** Subtracts measured canvas origin, excludes letterbox/pillarbox margins in `Fit` mode, applies `PanState` offsets in `100% Actual Size` mode, and scales into remote framebuffer coordinates.

---

## Single Resize Coordinator & Timeout Limitations (`RD-001`)

`RdAutoResizeState` (`crates/shellumi-app/src/main.rs`) tracks **one local in-flight** `PendingResizeRequest` per `RemoteSessionKey { tab_id, connection_generation }`, but **cannot guarantee remote protocol-level serialization** across timeouts.

### Current Implemented Behavior

```mermaid
stateDiagram-v2
    [*] --> Idle
    Idle --> Debouncing: Automatic layout change
    Debouncing --> InFlight: take_ready_to_dispatch when layout_gen matches layout_epoch
    Idle --> InFlight: Manual Match Viewport or Preset
    InFlight --> Idle: RemoteResize confirms dimensions
    InFlight --> Retrying: Local timeout or ResizeFailed with max 2 retries
    Retrying --> InFlight: Re-dispatch may overlap unresolved remote resize
    InFlight --> Idle: Retries exhausted or DisplayControlUnavailable
```

1. **Local In-Flight Tracking:** At most one `PendingResizeRequest` is marked `in_flight` locally; manual requests arriving mid-flight queue in `desired` rather than dispatching concurrently from the UI.
2. **No Per-Request Protocol Correlation:** `MS-RDPEDISP` / `ironrdp_displaycontrol` does **not** expose per-request acknowledgement correlation IDs or explicit resize-rejection PDUs.
3. **Worker Submission Failure vs. Server Rejection:** `SessionEvent::ResizeFailed` indicates local worker channel/submission failure (`input_sender.send`), not an authoritative server rejection PDU.
4. **Ambiguous Local Timeouts (`RD-001`):** A local timeout does **not** prove remote cancellation. `RdAutoResizeState` now transitions to `settling_after_timeout` instead of issuing overlapping automatic retries, resuming only after a late `RemoteResize` confirmation, an explicit manual resize, or reconnect.
5. **Layout-Generation & Cancellation Guards:** `Shellumi::invalidate_layout()` advances `layout_epoch` and bumps `debounce_generation`, while disabling auto-resize increments `auto_cancel_generation` so stale retries are dropped locally.
6. **Live Server Gap:** Live end-to-end resize acceptance against an external Windows RDP or `xrdp` server remains `NOT TESTED`.

### Proposed Safe Recovery Architecture (Proposed)

```mermaid
stateDiagram-v2
    [*] --> Idle
    Idle --> InFlight: Dispatch resize (record target WxH + timestamp)
    InFlight --> Idle: RemoteResize matches target WxH
    InFlight --> CooldownWait: Local timeout (do NOT retry immediately)
    CooldownWait --> Idle: Late RemoteResize observed / cooldown elapsed -> re-evaluate viewport once
```

Under the proposed conservative recovery model (`RD-001`), an ambiguous timeout transitions to a `CooldownWait` state instead of issuing an overlapping retry, reconciling against the latest measured viewport only after the remote channel settles.


First-frame deadlines are per transport generation. The protocol has 30 seconds to supply a usable image. A received image in an inactive tab does not exhaust the separate visible-canvas drawing budget; the asynchronous check stops after scene submission, disconnect, terminal error, or a superseding generation. A new visible interval starts a new 30-second drawing budget. This is an application session deadline, not an in-process CI watchdog.

### RDP folder consent

The desktop folder picker records an existing canonical directory for the current tab and vault, not a host setting. The selected directory is opened read-only by a manual RDP connection, revalidated against the selected path, and announced under a fixed share name. Losing the transport drops the share rather than reopening it automatically. Shared-vault RDP and view-only sessions cannot expose a local folder.
### Toolbar input isolation

A tab-scoped menu releases held remote input when it opens and owns keyboard focus. Its backdrop occludes the canvas, and the canvas callbacks independently reject input while the menu is open. Focus loss, window deactivation, and outside clicks dismiss the menu without forwarding input to the desktop.

New RDP and VNC tabs allow clipboard sharing by default for interactive sessions. A per-tab toggle seeds every transport before its clipboard channel becomes active; while connected it updates the worker through the existing identity-bound clipboard policy. Text sends remain paste-initiated. When Windows or macOS reports a new native file clipboard sequence, the foreground interactive RDP tab can offer it after file-format negotiation. The app scopes automatic offers to the selected vault and window, suppresses remote echoes and repeated sequences across tabs, and waits for the peer's matching acknowledgement before forwarding a deferred Ctrl+V. Linux retains the explicit paste/picker path. Disabling clipboard or entering view-only revokes send permission.
