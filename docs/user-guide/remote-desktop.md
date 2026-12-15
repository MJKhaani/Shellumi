# <img src="../../resources/icon_pack/icons/48/regular/rdp.png" width="24" height="24" alt="Remote Desktop"> Remote Desktop (RDP & VNC)

[Docs Home](../README.md) / [User Guide](README.md) / Remote Desktop

---

Shellumi provides native Rust Remote Desktop engines—**IronRDP** (`shellumi-rdp`) for Microsoft RDP and **RFB 3.3/3.7/3.8** (`shellumi-vnc`) for VNC—rendering directly into the GPUI canvas without external viewers (`mstsc`, `xfreerdp`, or VNC binaries).

> [!NOTE]
> **Feature Parity & Live Testing Boundary:**
> RDP and VNC are distinct protocols. Audio (`RDPSND`), Microphone (`MS-RDPEAI`), Drive Redirection (`RDPDR`), File Clipboard (`CLIPRDR`), and Dynamic Display Resizing (`MS-RDPEDISP`) are **RDP-only** capabilities and are hidden/disabled on VNC sessions. Live end-to-end acceptance against external Windows RDP, `xrdp`, and live VNC servers remains `NOT TESTED` in CI ([Verification Status](../qa/verification-status.md)).

---

## 1. Microsoft RDP (`shellumi-rdp`)

### Opening a saved session

Open the saved host to look up its credentials and begin connecting. Use **Cancel** to stop a pending attempt. If credentials are required, enter them in the session prompt and select **Connect** or press **Enter** inside the prompt. This entry applies only to the session.

**Waiting for desktop** means Shellumi is waiting for the remote computer to send a usable image. The session shows an error if that wait expires. Reopen a saved host to start a new vault credential lookup.

Fit, Actual Size and Fill control how the remote image is displayed in the local window. Actual Size uses one logical window pixel per source pixel. Hold **Shift** while scrolling to pan a clipped image in Actual Size mode. RDP resolution presets request a size from the remote computer when its display channel supports resizing. Selecting a preset turns off dynamic resize until you re-enable it. Match Viewport uses the current canvas size.

### Prerequisites & Host Configuration
- Target Windows host with **Remote Desktop** enabled (TCP `3389`) or Linux host running `xrdp`.
- In **Hosts → New Host → Protocol: RDP**, configure:
  - **Hostname / IP** & **Port** (default `3389`).
  - **Username** and optional **Domain** (e.g., `CORP`).
  - **Password** (via Existing Identity, Save for This Host, or Ask on Connect).
  - **Initial Resolution** (e.g., `1920x1080`) & **Color Depth**.
  - **Strict TLS:** Enabled by default with SHA-256 TOFU certificate pinning.
  - **View-Only Mode:** Blocks outgoing mouse/keyboard/clipboard/file/microphone input at both UI and worker boundaries (releasing any held inputs on activation).
  - **Peripheral Redirection (RDP-only):** **Audio (`RDPSND`)**, **Microphone (`MS-RDPEAI`, off by default)**, and **Shared Drives (`RDPDR`, disabled unless an explicit folder is authorized; read-only by default)**.
  - **Remote audio:** For a saved host, open **Edit → Advanced Settings → Audio Redirection**, save, and reconnect. When Windows negotiates redirected audio, choose its virtual **Remote Audio** output inside the session; a physical sound device on the Windows host is not required. Sound plays on the default device of the computer running Shellumi. If Windows has no Remote Audio device, confirm the host’s [Allow audio and video playback redirection policy](https://learn.microsoft.com/en-us/windows/client-management/mdm/policy-csp-admx-terminalserver#ts_client_audio) permits it. Audio redirection is unavailable in shared RDP sessions. The status does not report active just because packets arrive.

### RDP and VNC side panel
Connected RDP and VNC tabs hide the inventory sidebar. Use **Show remote desktop tools** at the upper right. The shared floating side panel covers the right edge without changing the canvas size or negotiated resolution. Click **×**, use the same toolbar toggle, or press **Esc** while the panel has focus. The panel blocks input on the area it covers. Clicking the exposed desktop dismisses it and sends the click to the remote desktop.

- **Interactive Input & Focus:** Click the canvas to focus remote keyboard and pointer capture (hover, left/right/middle clicks, drag, vertical/horizontal scroll). Press `Ctrl+Alt+Escape` at any time to release remote keyboard capture back to Shellumi.
- **Display Mode:** **Fit** (aspect-preserving scale), **Fill**, or **Actual Size** (1:1 pixel mapping with smooth panning).
- **Resolution & Dynamic Resizing (`MS-RDPEDISP`):** Toggle **Automatic Dynamic Resizing** (debounced on pane/window resize), trigger manual **Match Viewport**, or pick a **Fixed Resolution Preset**.
- **Special Keys:** Send `Ctrl+Alt+Del` (SAS), `Win/Super`, or `Alt+Tab` from **Keyboard and clipboard**.
- **Audio and microphone:** The RDP-only **Devices and transfers** tab separates files and shared folders from playback and microphone input. Use the speaker or microphone icon to mute, and drag the slider to adjust playback volume (0–100%) or microphone gain (0–100%). Focus a slider to adjust it with the arrow keys or jump to its limits with Home/End. The microphone is off by default and can only be enabled in the saved host’s settings before reconnecting.
- **Folder redirection:** Use **Choose local folder…** on the connection screen or in the session’s **Devices and transfers** tab to select one folder on the computer running Shellumi. If already connected, choose **Reconnect with folder**. On the remote Windows desktop, enter `\\tsclient\Shellumi` in File Explorer’s address bar, or look for the redirected drive in **This PC**. If it does not appear, check that the server permits drive redirection. No local folder is selected by default. To stop sharing, disconnect; closing the tab clears the selection, and an automatic reconnect does not reopen the share.
- **Clipboard (`CLIPRDR`):** Clipboard sharing starts **On** in new sessions. In the active interactive desktop, paste offers the local clipboard and remote copies can update the local clipboard. Background sessions do not receive local clipboard changes. Use **Keyboard and clipboard → Clipboard sharing** to turn both directions off for this tab (including RDP clipboard file sharing). This does not erase text already copied, or disable the remote machine’s own clipboard. The server can disable clipboard redirection.
- **Sending files to RDP:** On Windows and macOS, copy regular local files while an RDP tab is open, then return to its foreground interactive tab with **Clipboard sharing** on. Shellumi offers the copied files to that session, so you can use the remote Explorer **Paste** menu once the offer is accepted. A background tab doesn’t receive the offer. The remote computer can request the files once they’re offered; turn clipboard sharing off on sessions where you don’t want this. On Linux, use **Ctrl+V** inside the remote desktop to offer files on demand. **Devices and transfers → Send files…** also works for explicit file selection. The server must allow clipboard file redirection and negotiate long format names. VNC does not support clipboard file transfer.
- **Telemetry:** Compact rows show live frame rate, round-trip latency where measured, resolution, transfer byte totals, decode timings, and active channel status. Short windows can still scroll. VNC does not show RDP-only audio, microphone, drive, or file controls.
- **Close the session tab** to disconnect and return to where you opened it. Fullscreen is controlled by the window, not the side panel. Unexpected disconnects and connection errors leave the tab open for troubleshooting or retry.

---

## 2. VNC (`shellumi-vnc`)

### Prerequisites & Host Configuration
- Target host running Apple Screen Sharing, TigerVNC, TightVNC, or `x11vnc` (TCP `5900` or `5900 + Display`).
- In **Hosts → New Host → Protocol: VNC**, configure:
  - **Hostname / IP** & **Port** (default `5900`).
  - **Username** (optional) & **Password** (`VncAuth` DES challenge-response or No-Auth where server permits).
  - **Security / TLS:** Supports `VeNCrypt`/TLS when offered by the server; displays a clear warning for unencrypted VNC transport.
  - **Initial Resolution**, **Color Depth**, and **View-Only Mode**.
- **Supported VNC Features:** Raw, CopyRect, DesktopSize, Hextile, ZRLE, and Tight encodings; bidirectional text clipboard (`ClientCutText` / `ServerCutText`) with the same default-on per-tab toggle as RDP; Fit / Fill / Actual Size panning.

---

## 3. Security: TLS & TOFU Certificate Pinning

On first connection over TLS (RDP CredSSP/TLS or VNC `VeNCrypt`), Shellumi displays the server's **SHA-256 certificate fingerprint** for explicit TOFU confirmation. If the certificate changes on a later connection, Shellumi **blocks the connection** with a **Certificate Fingerprint Mismatch** warning until you explicitly review and accept or reject it.

---

## 4. Troubleshooting

| Symptom | Likely Cause | Resolution |
| --- | --- | --- |
| **Black screen on connect** | Headless display sleeping, locked session, or missing virtual display driver | Wake/unlock the remote session or attach a virtual display dummy on headless Linux/macOS hosts. |
| **CredSSP / NLA auth failure** | Wrong username/password or missing Windows domain prefix | Verify credentials and set **Domain** (or `DOMAIN\user`). |
| **Certificate mismatch alert** | Server certificate rotated/rebuilt, or potential MitM | Verify the new SHA-256 fingerprint out-of-band before accepting. |
| **Incorrect pointer position** | Stale canvas bounds or zoom/pan offset | Toggle **Fit** / **Actual Size** or trigger **Match Viewport** to refresh `CanvasTransform`. |
| **Dynamic resizing unavailable** | Server does not advertise `MS-RDPEDISP` (e.g., older Windows Server or minimal `xrdp`) | Use **Fit** mode or select a **Fixed Resolution Preset**. |
| **Resize timeout / oscillation (`RD-001`)** | High-latency link overlapping bounded retries | Wait a moment for the remote desktop to settle or use a fixed preset ([`RD-001`](../project/known-issues.md#rd-001--ambiguous-rdp-resize-timeouts-can-permit-overlapping-remote-negotiations)). |
| **Clipboard not syncing** | `CLIPRDR` / `ClientCutText` disabled on server or session in **View-Only** | Disable **View-Only** and verify server clipboard policy. |
| **Audio / Mic / Shared Drives missing** | Session is VNC (RDP-only features), OS mic permission denied, or server GPO blocks redirection | Confirm protocol is **RDP**, grant OS microphone permission, and verify server redirection policies. |


When reconnecting a saved host after disconnection or a connection error, Shellumi resolves its credentials again from the original unlocked vault. Explicitly editing credentials or recovering from rejected authentication opens the manual prompt instead. Select and unlock the original vault before retrying a saved connection.

### Diagnose silent RDP playback

Set **Settings → Diagnostics → Log level** to **Trace**, enable Audio Redirection for the RDP host, reconnect, and play a sound in Windows. In the Event Viewer, look for `RDP audio`: channel registration, empty device-companion handshake, first audio channel message, offered and matched format counts, first valid PCM packet, output setup, native callback, and first consumed frame identify how far playback got. The last marker confirms the local audio callback received a frame, not that the speakers were audible. Repeated queue problems are summarized rather than logged per packet. The diagnostics do not include audio samples. Restore your usual log level after collecting the trace.
