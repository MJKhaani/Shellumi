# Platform Integration

[Docs Home](../README.md) / [Architecture](README.md) / Platform Integration

---

- **Window Chrome (`crates/shellumi-app/src/ui/window_chrome.rs`):** macOS uses a unified transparent titlebar with traffic-light spacing (`14, 14`); Windows and Linux use `WindowDecorations::Server` (`appears_transparent: false`), rendering client fallback controls only if a compositor forces client decorations. Window close routes through `NavigationRequest::CloseWindow` (`window.remove_window()`).
- **No Startup Console Windows:**
  - Windows `shellumi-app.exe` compiles with `#![cfg_attr(target_os = "windows", windows_subsystem = "windows")]` (PE subsystem `WINDOWS_GUI = 2`), while `shellumi-cli.exe` retains `WINDOWS_CUI = 3`.
  - Non-interactive helper subprocesses use `shellumi_core::process::background_command()` (`CREATE_NO_WINDOW` on Windows) without applying it to PTY/ConPTY sessions.
  - Linux `packaging/linux/shellumi.desktop` sets `Terminal=false`.
- **Application Data Paths (`crates/shellumi-app/src/data_path.rs`):**
  - macOS: `~/Library/Application Support/Shellumi`
  - Linux: `$XDG_DATA_HOME/shellumi` or `~/.local/share/shellumi`
  - Windows: `%APPDATA%\Shellumi`
- **Icons (`crates/shellumi-app/src/ui/icon.rs`):** Loads 168 icons across 5 resolutions (`32`, `48`, `64`, `128`, `256`) and 2 states (`regular`, `hover`) from `resources/icon_pack` (overrideable via `SHELLUMI_ICONS_DIR`).

## Windows executable and workspace window icon

The integrated workspace titlebar uses the hover variant of `shellumi_logo.png` on all platforms. Windows builds must compile `resources/shellumi.ico` as resource ID 1 and link it into `shellumi-app.exe` (not the CLI or test executables). MSVC builds discover the Windows SDK resource compiler or use `RC`; GNU builds use `WINDRES` or `windres`. A missing resource compiler is a build error, not a silently unbranded executable. CI and release packaging use `scripts/verify-windows-icon.py` to validate the actual executable's icon group and extraction. Native workspace windows also receive the embedded icon via `WM_SETICON`. Native Explorer and taskbar appearance still require interactive Windows acceptance; previously published binaries must be rebuilt.

## Status-area integration

The application owns one Rust tray object and dispatches native menu actions to
GPUI through a bounded channel. The native status-area backend is AppKit on
macOS, Shell_NotifyIcon on Windows, and StatusNotifierItem over D-Bus on Linux;
there is no GTK application loop or synchronized preference. Tray entries
contain only fixed Shellumi labels, never vault names, hostnames or credentials.

The close-to-tray controller intercepts only a final ordinary close when both
preferences are on and the native icon is registered; it hides the existing
AppKit or Win32 window rather than destroying it. Linux GPUI cannot reliably
hide and restore a Wayland toplevel, so the icon never changes close behavior
there. Explicit application Quit follows the inspector draft guard in every
window, then uses GPUI quit and session cleanup. Hiding a window is not a security
lock and does not stop existing activity.

## Offline release notes

The primary desktop launch records the highest successfully opened application
version in an atomically replaced, device-local receipt. It does this only
after storage initialization succeeds, including any required schema recovery
or migration. Onboarding records the version without opening a page. An
existing installation without a receipt can see the page once when first
running a version with this feature. Additional vault windows do not claim
the launch receipt. The version record is not a vault schema change and
does not participate in backups or synchronization.

The page reads the application version's section of the compiled-in
changelog (or labeled Unreleased notes if unavailable). It has no network
client and is independent of update discovery and package verification.
