# <img src="../../resources/icon_pack/icons/48/regular/terminal.png" width="24" height="24" alt="Terminal"> Terminal & Connection Sessions

[Docs Home](../README.md) / [User Guide](README.md) / Terminal

---

Shellumi's GPU-accelerated terminal (`shellumi-terminal` + GPUI) handles interactive SSH sessions, local OS shells, and serial/telnet/Mosh sessions.

## Connection Types & Runtime Status

| Session Type | Implementation Status | Runtime Notes & Dependencies |
| --- | --- | --- |
| **SSHv2** | Implemented | External system OpenSSH (`ssh`) transport with TOFU `known_hosts` verification, jump hosts, askpass credential handling, and port forwarding. |
| **Local Terminal** | Implemented | Native PTY on macOS/Linux (`$SHELL` / `/bin/sh`) and ConPTY on Windows (`%COMSPEC%` / `cmd.exe`; Windows interactive `NOT TESTED`). |
| **Serial** | Implemented (core + CLI) | Device discovery (`shellumi-cli serial-ports`) and configurable baud rate. |
| **Telnet** | Partial | Option negotiation & unencrypted-traffic warning; live telnet server `NOT TESTED`. |
| **Mosh** | Partial | Capability config, prediction modes (`adaptive`/`always`/`never`/`experimental`), and askpass error propagation (`build_mosh_terminal_command`); requires `mosh-client`/`mosh-server`, live Mosh server `NOT TESTED`. |

---

## Multi-Terminal Workflow: Tabs, Splits & Broadcast Input

- **Session Tabs:** Open multiple hosts or local shells in parallel tabs; rename, switch, or close tabs (closing a dirty/active session respects confirmation guards).
- **Split Panes:** Split the active terminal vertically or horizontally to view logs alongside interactive commands.
- **Broadcast Input:** Toggle Broadcast Mode explicitly to send keystrokes to selected panes simultaneously. Active broadcast targets are highlighted visually, individual panes can be excluded, and broadcast can be disabled immediately.
- **Scrollback & Search:** Search terminal scrollback with case-sensitive or regex matching and jump between next/previous matches.

---

## Appearance & Keyboard Shortcuts

- Configure font family, font size, cursor shape/blink, color theme (Dark / Light / High Contrast / System), and scrollback limits in **Settings → Terminal** and **Settings → Appearance**.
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
  - Reversible shell hooks via `shellumi-cli shell-hook <bash|zsh|fish|powershell>`.
  - `AutocompleteEngine` (`shellumi-cli complete`) and `PasswordPromptDetector` (`shellumi-cli prompt-detect`).
  - Session recording/playback/redaction (`.cast` format) in [Session Recording](session-recording.md).
- **Planned:** Full inline GUI autocomplete popup integration and optional AI command assistant (`REQ-AI-001`..`003`).

### Default local shell

In **Settings → Terminal → Default local shell**, choose an available profile. Automatic prefers PowerShell 7, then Windows PowerShell, on Windows; it uses the login shell on macOS/Linux. Command Prompt and detected Git Bash installations remain selectable on Windows; detected Bash, Zsh and Fish are selectable on macOS/Linux. WSL distribution selection is not implemented. A removed shell profile falls back to Automatic. Preferences are device-local and apply to new local sessions, splits and restored workspaces, not existing PTYs. Windows Command Prompt uses `cd` to print the working directory; PowerShell supports `pwd`. Native acceptance pending.
