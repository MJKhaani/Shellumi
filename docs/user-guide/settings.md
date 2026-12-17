# <img src="../../resources/icon_pack/icons/48/regular/settings.png" width="24" height="24" alt="Settings"> Application Settings

[Docs Home](../README.md) / [User Guide](README.md) / Settings

---

Open **Settings** from the bottom of the left navigation rail (or `Cmd+,` on macOS) to inspect and adjust Shellumi's preferences, security status, and synchronization configuration.


**Updating Shellumi:** In **Settings → Updates**, check the release notes, then choose **Download update** where signed packages are supported. **Keep working** dismisses the download dialog without canceling. **Restart later** keeps the verified package without installing it. Eligible experimental Windows portable builds can **Install & restart** after open sessions and other windows are closed. Other installs open the system installer or verified download folder. See [update verification](../development/update-signing.md).

## Persisted Desktop Preferences (`Preferences`)

The following preferences are stored per vault database in `database.with_extension("preferences.json")` (e.g., `default.preferences.json`, never containing secrets; see [Configuration Reference](../reference/configuration.md)):

| Setting | Default | Valid Range | Applies |
| --- | --- | --- | --- |
| **Terminal Font Family** | JetBrainsMono Nerd Font Mono | JetBrainsMono / FiraCode / Hack / System | Immediate on open terminals |
| **Terminal Line Height** | 150% | 100..=200% | Immediate on open terminals |
| **Font Ligatures** | Off | Boolean | Stored preference; renderer support must be verified |
| **Terminal Font Size** | `14` px | `10..=24` | Immediate on open terminals |
| **UI Font Size** | `13` px | `11..=18` | Immediate across UI |
| **Scrollback Lines** | `5000` | `100..=50000` | New / active terminal buffers |
| **Show Hidden Files (SFTP)** | `false` | `true` / `false` | SFTP local/remote panes |
| **Startup Overview** | `false` | `true` / `false` | Next launch |
| **Bell Mode** | `"both"` | `"off"` / `"audible"` / `"visual"` / `"both"` | Immediate |
| **Bell Volume** | `70` | `0..=100` | Immediate |
| **Cursor Shape** | `"block"` | `"block"` / `"underline"` / `"beam"` | Immediate on open terminals |
| **Cursor Blink** | `true` | `true` / `false` | Immediate on open terminals |
| **Copy on Select** | `false` | `true` / `false` | Immediate |
| **Record Input (opt-in)** | `false` | `true` / `false` | New / active recordings |
| **OSC 52 Clipboard Policy** | `"deny"` | `"deny"` / `"prompt"` / `"allow_write"` | Immediate (reads always denied) |

## Settings Sections

- **Appearance & Terminal:** Adjust UI text and colors, and try terminal palettes and fonts with a pinned live prompt.
- **Shell Integration:** Select Zsh, Bash, or Fish under **Set up a shell hook**, then choose **Copy setup command** or **Preview script**. Scroll down for prompt markers, password prompt samples, and offline autocomplete examples on the same page. The Command Palette action **Open Shell Integration Settings** opens this page directly; use it from an active terminal to inspect that pane's prompt markers. Nothing is installed automatically.
- **About Shellumi:** Find the installed version and build, **What's New**, and project links under **System**. The description and build details use the full width below the logo and title. Choose a bundled license under **Licenses and notices** to read or copy its text. The menu opens over the page without moving the text. The application menu's **About Shellumi** action opens the same category.
- **Connections & Security:** Review TOFU host-key policy (always enforced) and OS credential-store status.
- **Synchronization:** Opt in to personal [Google Drive Sync](../synchronization/google-drive.md) or manage [Shellumi Server](../synchronization/shellumi-server.md) vault connections.
- **Diagnostics → Log level:** Choose Error (default), Warn, Info, Debug, or Trace from the dropdown. The new level applies immediately after saving. The preference stays on this device and does not change logging for the CLI or terminal recordings. If `SHELLUMI_LOG` or `RUST_LOG` is overriding it, the page names the variable. Use Debug or Trace only while troubleshooting and review logs before sharing. **Run diagnostics** remains available on the same page.

## Platform & Environment Overrides

- Runtime environment variables (`SHELLUMI_VAULT_PATH`, `SHELLUMI_CREDENTIAL_STORE`, `SHELLUMI_CREDENTIAL_VAULT_PASSPHRASE`, `SHELLUMI_LOG`, `SHELLUMI_DEVICE_ID`) take effect at process startup and are documented in [Environment Variables](../reference/environment-variables.md).
- Shellumi never phones home, collects telemetry, or forces automatic updates (`REQ-ARCH-001`, `REQ-SET-002`).

## Terminal font selection and navigation

Settings includes a category search, independently scrolling navigation, a terminal font selector and preview, and category-specific reset. Font names unavailable on the platform are labeled unavailable. Official builds are configured to embed the three pinned Nerd Font Mono families; see [font provisioning](../../resources/fonts/README.md). The platform fallback is used when the selected family is not registered. Font notices are available in About Shellumi. Button icons are embedded vectors and do not require a Nerd Font or any other font download.

The active-vault preference file is still the persistence authority in this increment. The global settings migration and full protocol/default/provider settings redesign are not yet implemented; see [the roadmap](../project/roadmap.md).

### Navigation, terminal themes and Google Drive

Overview is the default for new preference files; explicit existing Hosts preferences are retained. Overview and Workspaces are available in both sidebar modes. Settings has icon navigation, groups and cards. The Terminal theme gallery has Dark and Light categories, each with standard, Dimmed, High Contrast, Color Blind, and Legacy choices. Each category contains at least ten palettes. The prompt preview stays pinned above the Terminal settings while you browse. The original Shellumi Dark, Dracula, Nord and Solarized Dark/Light choices remain available; switching palettes updates open terminals independently of the application theme. About Shellumi contains third-party font notices.

In Settings → Synchronization → Google Drive, select Connect / Reauthenticate. Official builds use packaged credentials; self-built clients can expand Custom OAuth configuration. Authentication uses the system browser and secure credential store without rerunning onboarding. It does not change vault synchronization consent. Live Google OAuth and native rendering acceptance remain NOT TESTED.

Appearance → Color scheme offers Follow system (default for new setups), Graphite Dark, Light, and Midnight Blue. The preference is device-wide and saved separately from vault settings. The terminal palette remains independent. Legacy literal styling and platform chrome still require native visual/contrast acceptance; NOT TESTED.

**Settings → Appearance → Interface animations** is on by default. Open the Command Palette to see it rise into place, switch sidebar sections to see the active marker grow, or open an inspector to see it slide in. Settings categories and Discovery steps fade in without replaying on each search or filter change. Ordinary switches glide when toggled. Turn this setting off for instant changes. Trust confirmations and live terminal, replay, SFTP and remote-desktop canvases stay steady.

Button styling uses explicit foreground/background pairs for primary, secondary, danger, ghost, selected and disabled controls. Hover and pressed states keep their matching foreground colors. The shared buttons, Overview, Hosts toolbar and terminal toolbars use this palette. Native keyboard and visual acceptance remains pending.

### Terminal split selection and connection status

The split-host picker filters the unlocked active vault by host name, destination address, username, port, group, tag and protocol. It excludes graphical hosts and always offers Local Terminal. Results scroll within a bounded dialog; a single matching saved host can be selected with Enter, and Escape cancels. Native keyboard acceptance is pending. RDP explicitly terminated by the server is not automatically retried; use manual reconnect after resolving a competing session. Do not share raw logs produced by older builds with SSPI debug logging; rotate credentials if a log contains serialized authentication material.

Diagnostics accept application-owned tracing targets only; dependency packet, SQL and authentication traces are blocked independently of log level. This is not a guarantee that arbitrary application-authored message strings or explicit terminal recordings are secret-free. RDP bulk compression is disabled as a compatibility workaround for IronRDP issue #1193; TLS/NLA and dynamic display control remain enabled. Live resize acceptance is pending.

RDP now opens at the configured remote resolution and scales the image locally (Fit). Automatic live resolution changes are off at each new transport; enable them explicitly after Windows has finished logging in. If a live resize is not acknowledged within ten seconds, further resize requests are paused until the requested size arrives or the transport is reconnected. This is a compatibility mitigation, not a verified upstream reactivation fix.

For RDP, CredSSP remains enabled, but redundant Client Info auto-logon is disabled to avoid a Windows session-unlock hang. TLS-only hosts may show an interactive sign-in screen. Debug logs report decoded frame totals and idle duration every ten seconds; trace logs also report the UI's accepted framebuffer sequence. These counters contain no image contents or credentials. An idle frame counter is not proof of a dead connection.

For an RDP desktop that renders but does not respond to input, run with `SHELLUMI_LOG=trace`. Compare the `RDP UI input progress` and `RDP worker input progress` counters after clicking the image and pressing a non-sensitive key. UI rejection counts distinguish missing geometry, disconnected, view-only and unsupported input. Worker submission means admission to the IronRDP engine queue, not confirmation of network delivery or remote execution. No key values, coordinates, or clipboard contents are logged by these counters. Live interactive acceptance remains pending.

### Device and vault preference boundaries

Application appearance, sidebar collapse, startup screen, terminal presentation and file display preferences belong to the device data root, not to an individual vault. Existing ordinary preferences are read from the default vault only as a migration fallback. Clipboard security, recording input consent and Google Drive consent remain vault-scoped. The new device preference file contains no credential or vault content. Native cross-platform and multi-window verification remains pending.

## Monitoring

- **Automatic host logos** checks supported operating systems on an eligible saved SSH terminal, without guessing from names or tags. A manual choice in the Host Inspector overrides the result.
- **Terminal resources (Experimental)** shows three equal-width line graphs in each supported SSH pane, including inactive panes in the visible split workspace. Graphs have no separate background. Set **Resource graph opacity** from 0% to 100% (default 65%) to control how much they dim at rest. Hover over a pane’s graphs for full opacity and plain-text CPU, memory, and network details. Each line tracks recent samples from oldest to newest. Missing samples are left blank rather than drawn as zero. Linux and macOS provide CPU, memory and network rates. [Cisco IOS, IOS XE, and NX-OS](terminal.md#cisco-ios-ios-xe-and-nx-os-experimental) use a separate, trusted SSH CLI and a minimum 30-second interval. For Linux and macOS targets, enable monitoring before opening the saved direct SSH terminal, then connect normally with your password or key. Reconnect an already-open terminal after enabling it. There is no second password prompt, and a normally authorized Keychain may not prompt at all. If the SSH server refuses an extra channel, the terminal stays connected and Shellumi stops its background probes for that terminal. This is not a password failure. Neither RDP/VNC nor jump-only SSH is monitored.
- **Host reachability (ICMP)** uses the same outline for the OS logo and its protocol fallback in Hosts Grid and List. A green border hugs the OS logo and gives a visible double heartbeat every few seconds while the most recent ping is a reply; amber means no reply, and a neutral outline means no current result. Hover over the icon for the exact status. A missing reply is not proof that the host is offline or that SSH/RDP is unavailable. Hosts behind a jump-only route aren’t checked.
- All three switches are off by default. Set the resource interval (5–300 seconds, default 5) and the reachability interval (15–600 seconds, default 30) separately. **Reset category** turns them off and restores the intervals.

## System tray and closing windows

In **Settings → General**, turn on **System tray icon** to put **Show Shellumi**
and **Quit Shellumi** in the Windows notification area, macOS menu bar, or a Linux
desktop with a StatusNotifierItem tray. On Linux the icon depends on your
desktop's tray support, which may need to be enabled separately. On Wayland,
the compositor may decline requests to focus an existing window.

On Windows and macOS, separately turn on **Keep running when the last window
closes** to hide the final window rather than close it. Background sessions,
transfers, recordings, and unsaved inspector drafts stay active. This does
**not** lock the vault; use your operating system's lock screen when you step
away. The X still closes individual windows when other windows are open. Click
**Show Shellumi** in the tray to return to the same window, or **Quit Shellumi**
to exit; if a draft has unsaved changes, Shellumi asks before discarding it.
Turning off the tray icon also turns off keep-running.

Both options are off by default. Keep-running is unavailable on Linux, and
Shellumi falls back to normal window closing if it cannot verify that the icon
is available. If the icon becomes unavailable while the window is hidden,
Shellumi tries to reveal the window again. Tray preferences are device-local
and not synchronized.

## What's New after updating

After updating an existing installation, Shellumi opens **What's New** once
for the new version, after your vault opens successfully. The same applies
to a manually installed update. Click **Done** to return to your normal
startup view, or reopen the notes from **About Shellumi → What's New**.
A fresh setup does not open the page automatically. On this page, scroll the
notes independently; **Done** stays visible above them.

Release notes are bundled and work offline. Builds without a matching
version section show the bundled Unreleased notes, labeled as such. The
version receipt stays on this device and does not change or sync your vault.
