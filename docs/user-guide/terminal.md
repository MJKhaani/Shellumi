# <img src="../../resources/icon_pack/icons/48/regular/terminal.png" width="24" height="24" alt="Terminal"> Terminal & Connection Sessions

[Docs Home](../README.md) / [User Guide](README.md) / Terminal

---

Shellumi's GPU-accelerated terminal (`shellumi-terminal` + GPUI) handles interactive SSH sessions, local OS shells, and serial/telnet/Mosh sessions.

## Connection Types & Runtime Status

| Session Type | Implementation Status | Runtime Notes & Dependencies |
| --- | --- | --- |
| **SSHv2** | Implemented | External system OpenSSH (`ssh`) transport with TOFU `known_hosts` verification, jump hosts, askpass credential handling, and port forwarding. |
| **Local Terminal** | Implemented | Native PTY on macOS/Linux (`$SHELL` / `/bin/sh`) and ConPTY on Windows (`%COMSPEC%` / `cmd.exe`; Windows interactive `NOT TESTED`). |
| **Serial** | Experimental (desktop + CLI) | Native serial I/O and local device discovery on macOS, Linux and Windows; USB hardware acceptance pending. |
| **Telnet** | Partial | Option negotiation & unencrypted-traffic warning; live telnet server `NOT TESTED`. |
| **Mosh** | Partial | Capability config, prediction modes (`adaptive`/`always`/`never`/`experimental`), and askpass error propagation (`build_mosh_terminal_command`); requires `mosh-client`/`mosh-server`, live Mosh server `NOT TESTED`. |

---

## Serial consoles

Create a **Serial** host, select a detected local port or enter its device path, and choose the framing your equipment expects. The **Console: 9600 8N1** preset selects eight data bits, no parity, one stop bit, and no flow control. Shellumi applies all the selected fields, not just the baud rate. Serial is a local device connection; reselect the port if a restored profile names a path that does not exist on this computer.

For a quick session, enter `serial:COM3@9600` or `serial:/dev/ttyUSB0@9600` in Quick Connect. Without `@baud`, the default is 115200. Advanced framing is configured in a saved host. The native transport uses [serialport-rs 4.10.1](https://crates.io/crates/serialport/4.10.1), licensed under MPL-2.0; the CLI uses [crossterm 0.29.0](https://crates.io/crates/crossterm/0.29.0) under MIT for interactive terminal input. Use **Reconnect serial** or **Cmd/Ctrl+Shift+R** in a serial pane to reconnect to a verified original adapter. If the adapter cannot be identified, select it again manually instead. No automatic reconnect or physical adapter substitution occurs.

## Multi-Terminal Workflow: Tabs, Splits & Broadcast Input

The session title is in the tab bar. The inventory sidebar stays hidden in live sessions, leaving space for the session itself. Use **Show terminal tools** in the upper-right corner to open the floating right-side panel. It covers the right edge without resizing the terminal or changing its rows and columns. Click the terminal, click **×**, or press **Esc** while the panel has focus to dismiss it. New sessions always start with the tools closed. Split layouts keep a small label and, when enabled, independent resource graphs in each supported SSH pane. The region below the terminal is reclaimed when no notification is visible. Telnet warnings and active recording or broadcast indicators remain visible.

**Terminal tools** has four tabs:

- **Commands:** Split, record, save a multi-pane workspace, search scrollback, and manage the selected pane. Broadcast is explicit and its status remains visible when the sidebar is closed.
  Drag the line between panes to resize them without restarting their sessions. Capture the adjusted sizes with **Save workspace**.
- **Snippets:** Shows packages compatible with the selected pane. For example, on Linux with Zsh it shows Linux-common and Zsh packages, plus general packages. Use **All packages** to browse without the compatibility filter. Use the **OS** and **Shell** controls if Shellumi cannot identify the target or you have switched to a shell it cannot detect. A manual selection affects only that pane until it closes or reconnects. Copy or run remains explicit and is subject to active vault and session permissions. Create packages and snippets in the main Snippets view.
- **History:** The selected pane shows up to 100 recent entries from the running Bash or Zsh shell, including commands it has not written to disk. On the machine that runs the shell (local or over SSH), load the current hook from **Settings → Shell Integration** and open a new shell. Run `shellumi-history` in that pane to load once, or set `SHELLUMI_LIVE_HISTORY=1` before loading the hook to refresh at each prompt. Automatic snapshots are off by default. Shellumi does not type commands into the terminal on your behalf. The list is display-only and may contain secrets; the snapshot is not included in Shellumi recordings, collaboration output, or vault sync. Only enable automatic snapshots in terminals you trust with that history.
  - Without a live snapshot, **Load saved host history** is a separate fallback for supported saved SSH sessions from macOS or Linux. It reads the account’s default Bash or Zsh history file over the existing authenticated connection and can contain commands from other sessions. Older prompt hooks may also show commands they reported in this pane. Neither fallback is the running shell’s full history.
- **Visual:** Pick terminal font, font size, or a theme from its terminal-color preview card. Adjust idle resource-graph opacity here too. Changes apply to terminals on this device, not the app theme.

- **Session Tabs:** Open multiple hosts or local shells in parallel tabs; rename, switch, or close tabs (closing a dirty/active session respects confirmation guards).
- **Split Panes:** Split the active terminal vertically or horizontally to view logs alongside interactive commands.
- **Broadcast Input:** Toggle Broadcast Mode explicitly to send keystrokes to selected panes simultaneously. Active broadcast targets are highlighted visually, individual panes can be excluded, and broadcast can be disabled immediately.
- **Scrollback & Search:** Search terminal scrollback with case-sensitive or regex matching and jump between next/previous matches.

---

### Separate SSH connections for monitoring

The ability to share the foreground SSH connection depends on the computer running Shellumi, not the remote host’s OS. In particular, a Windows client may need a separate connection even to an Ubuntu host.

With experimental resource monitoring enabled, choose **Start separate SSH monitor** in the resource row of an eligible direct SSH pane if connection sharing is unavailable. This opens an additional, read-only monitoring connection for that pane without reconnecting the terminal or changing the saved host. For future sessions, enable **Use separate SSH connection for terminal monitoring** in the host’s **Advanced Settings**, save, and reconnect. Shellumi opens one background SSH connection per monitored pane and reuses it for each sample instead of opening command channels on the main connection. When the SSH client exposes foreground authentication readiness, the first sample starts as soon as the connection is ready; later samples follow the configured interval. Network throughput needs two counter samples. The background connection closes when the pane disconnects, its tab is hidden, or monitoring stops. If the network or server closes it first, Shellumi retries with backoff while the pane remains eligible. It never types into your terminal. The host must already be trusted and support noninteractive sign-in. When connection sharing is unavailable, Shellumi does not open a separate connection without one of these choices. Jump hosts and vault-imported SSH keys are not supported by the separate path.

The monitoring row reserves the same space while waiting and after data arrives. Missing measurements stay blank rather than being drawn as zero.

### Cisco IOS, IOS XE, and NX-OS (Experimental)

For a trusted direct SSH host, select a Cisco icon or use a Cisco host imported from CDP. Leave **Use separate SSH connection for terminal monitoring** enabled (the default for these hosts) and reconnect. Shellumi runs `show version` once per background connection to choose the read-only commands for that OS, then runs those commands in the same CLI session on each poll. It never writes into your interactive terminal and does not use SNMP. The background account must have permission to run the commands without an additional login prompt, and the switch must allow a second simultaneous SSH login. IOS XE uses its compact interface counter table and control-processor memory summary. An unresponsive memory probe is skipped for that monitor so CPU and network samples are preserved. Unrelated output is discarded as it arrives. An unrecognized sample is retried on the same background connection. If the switch closes the foreground session when a second login starts, disable monitoring for that host while you check the switch’s SSH session limits and logs.

- **IOS and IOS XE:** `show processes cpu`, `show memory`, and `show interfaces` report IOS CPU, processor-pool memory, and physical Ethernet byte counts.
- **NX-OS:** `show system resources` and `show interface counters` report aggregate CPU, system memory, and physical Ethernet byte counts.
- The Cisco interval is at least 30 seconds. Traffic rates need two samples, and aggregate/link-layer interfaces are excluded to prevent double counting. Unsupported output or counters remain unavailable, not zero. Model and release formats vary; physical device verification is pending.

## Appearance & Keyboard Shortcuts

- In **Settings → Terminal**, choose a palette card by category and compare it with your selected font, size, and line height in the pinned prompt preview. **Terminal tools → Visual** has a compact version of the same gallery, and Setup offers the categorized palettes before you launch. App colors in **Settings → Appearance** are independent.
- **Color Blind** palettes are designed to make common ANSI roles easier to distinguish through hue and brightness. The authored color-blind palettes use orange for errors and blue for success instead of relying on red versus green. They aren’t a guarantee for every color vision difference or for applications that send their own true-color values.
- The 100 new palettes are original Shellumi designs. The five previously bundled themes keep their original names and colors.
- See [Keyboard Shortcuts](../reference/keyboard-shortcuts.md) for all verified registered bindings (note: macOS `Cmd+C`/`Cmd+V` copy/paste inside terminal buffers uses context/selection actions rather than overriding raw terminal `Ctrl+C` `SIGINT`).

---

## Host-Key Verification, Cancellation & Reconnection

- **TOFU Host-Key Verification:** For a direct saved SSH session, Shellumi checks the server without credentials first. If the server key isn't saved, verify the displayed SHA-256 fingerprint from the server console or another trusted source, then select **Save key and connect**. Cancel does not save the key or start login. If the key doesn't match, compare the saved and new fingerprints. **Replace verified key and connect** is available only for one unambiguous entry in the ordinary per-user known-host file. Verify the rotation independently before using it. For hashed, shared or system-managed entries, review the mismatch in OpenSSH instead. If Shellumi cannot understand the OpenSSH prompt, it alerts you and stops without sending credentials. Quick Connect, proxy/jump routes, and other transports retain their existing trust handling.
- **Legacy SSH algorithms:** If a direct saved host cannot negotiate a transport algorithm and your OpenSSH supports one of the known legacy choices it offers, Shellumi asks **Try legacy SSH algorithms?** when the preference is off. **Try once** does not change Settings and does not approve any host key. It retries the credential-free check first. Failures such as a changed host key, a bad password, or a connection timeout do not trigger this offer. An RSA key does not by itself require legacy mode; RSA/SHA-2 remains usable without it.
- **Connection Cancellation:** Long-running connection handshakes can be canceled via `ConnectionOpRegistry` without leaving stale tabs or orphaned auth prompts.
- **Reconnection:** Disconnected tabs display clear status and allow one-click reconnect without re-entering saved credentials.

---

## Shell Integration, Autocomplete & Session Recording (Implemented vs. Planned)

- **Implemented:**
  - In **Settings → Shell Integration**, preview Bash, Zsh, and Fish hooks or copy the setup line for the machine running that shell. The app does not modify local or remote shell configuration. To see live prompt markers from a pane, open **Open Shell Integration Settings** from the Command Palette while the terminal is active. The CLI also offers `shellumi-cli shell-hook powershell`. The current hooks report the shell on each prompt for snippet filtering. Replace an older installed hook to add this signal, or choose a shell manually in the panel. Remote login-shell preferences are not used to infer the active shell.
  - `AutocompleteEngine` (`shellumi-cli complete`) and `PasswordPromptDetector` (`shellumi-cli prompt-detect`).
  - Session recording/playback/redaction (`.cast` format) in [Session Recording](session-recording.md).
- **Planned:** Full inline GUI autocomplete popup integration and optional AI command assistant (`REQ-AI-001`..`003`).

### Default local shell

In **Settings → Terminal → Default local shell**, choose an available profile. Automatic prefers PowerShell 7, then Windows PowerShell, on Windows; it uses the login shell on macOS/Linux. Command Prompt and detected Git Bash installations remain selectable on Windows; detected Bash, Zsh and Fish are selectable on macOS/Linux. WSL distribution selection is not implemented. A removed shell profile falls back to Automatic. Preferences are device-local and apply to new local sessions, splits and restored workspaces, not existing PTYs. Windows Command Prompt uses `cd` to print the working directory; PowerShell supports `pwd`. Native acceptance pending.
