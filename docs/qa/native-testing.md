[Documentation Home](../README.md) > [QA](README.md) > **Native OS Testing**

# Native OS Testing

Automated CI verifies compilation and unit/integration test suites on macOS, Linux, and Windows, but **does not launch an interactive desktop session**. This checklist governs native OS verification.

## macOS (`aarch64-apple-darwin` / `x86_64-apple-darwin`)

- **Packaging:** `.app` bundle and `.dmg` release artifact launch cleanly without Gatekeeper or missing-framework errors.
- **Keychain:** `MacOsKeychainStore` reads, writes, and deletes vault/host secrets without repeated unexpected prompts.
- **Windowing & Menus:** Native macOS menu bar (`Menu`, `MenuItem`, `SystemMenuType`) and registered `cmd-*` shortcuts operate as documented in [Keyboard Shortcuts](../reference/keyboard-shortcuts.md).
- **PTY & Terminal:** Local shell (`zsh`/`bash`), interactive SSH, resize (`SIGWINCH`), and scrollback work under Retina scaling.
- **Status:** Core workspace, setup wizard, and visual screenshot baseline (`resources/screenshots/shellumi-macos.png`) verified on macOS; full release-matrix interactive sign-off is tracked per release in [Verification Status](verification-status.md).

## Windows (`x86_64-pc-windows-msvc`) — `NOT TESTED` interactively

The following native behaviors compile and pass headless unit/integration tests in CI, but require interactive Windows verification (`NOT TESTED` in current baseline):

- **Subsystem & Subprocesses:** `shellumi.exe` (`#![cfg_attr(target_os = "windows", windows_subsystem = "windows")]`) launches from Explorer, Start Menu, and MSI/portable packages without spawning a stray console window, while background helpers apply `CREATE_NO_WINDOW` and ConPTY remains interactive.
- **Credential Manager:** `WindowsCredentialManagerStore` (native Win32) must persist and retrieve a synthetic test secret across restarts. Confirm the native health probe succeeds, and that a real migrated vault unlocks after restart without deleting or reinitializing its database.
- **SSH Askpass:** Dedicated askpass/credential-helper piped communication works when launched from the GUI subsystem.
- **High-DPI & Clipboard:** Multi-monitor DPI scaling and clipboard copy/paste in terminal and remote desktop views.

## Linux (`x86_64-unknown-linux-gnu`) — `NOT TESTED` interactively

The following native behaviors compile and pass headless unit/integration tests in CI, but require interactive Linux desktop verification (`NOT TESTED` in current baseline):

- **Desktop Entry & Launchers:** `packaging/linux/shellumi.desktop` (`Terminal=false`) launches cleanly from GNOME and KDE application menus under X11 and Wayland without spawning an extra terminal emulator.
- **Secret Service:** `LinuxSecretServiceStore` (`secret-tool` / D-Bus Secret Service) unlocks and stores credentials, and gracefully falls back when no Secret Service daemon is running.
- **Packaging:** `.deb` / `.rpm` / AppImage or binary tarball installs icons, desktop entry, and `shellumi-cli` cleanly.

### Windows onboarding stack reserve and inspector acceptance

- Verify the packaged GUI executable has a PE stack reserve of at least 16 MiB (CI checks this). Complete fresh onboarding and reopen the workspace without a crash; repeat on an existing-vault recovery path without deleting user data.
- Create and edit hosts for each supported protocol. Confirm essential fields remain visible, optional disclosures preserve draft values, and changing protocol uses the existing capability validation.
- Trigger a harmless validation error, verify that the compact red-bordered notice stays within the inspector, and use **Copy full error**. Verify that long Unicode diagnostics are preserved in the clipboard after redaction, no credentials are copied, and Save/Cancel remain accessible at minimum window size.
- Confirm success, informational, and warning notices use the same visual component and that cleartext protocol warnings remain visible.

These interactive checks are pending until executed on the target OS.


### Workspace regression acceptance (all platforms)

- At 940×650, 1024×768, 1440×900, and 1920×1080, open every host disclosure and protocol selector. Confirm the inspector heading and Save/Cancel remain visible while only the body scrolls.
- Maximize, restore, resize, collapse the sidebar, and switch tabs and vaults; repeat at 100%, 125%, 150%, and 200% Windows DPI. Confirm no stale or over-wide inspector.
- Connect RDP and VNC from Hosts and Quick Connect. No host inspector, split controls, or terminal snippets should appear. Telemetry may be opened explicitly for the current session only.
- In a single SSH or local shell tab, verify the host name is not repeated in the terminal workspace, the action icons are visible without optional fonts, share one slim row and show hover labels, and the grid reaches the bottom when no notice is present. Trigger and dismiss a notice, then check the cursor, selection and mouse reporting still align after resize. In split layouts, check pane labels and controls at minimum window size. For WinRM, check the connected console has only one compact status/action row.
- With resource monitoring enabled, split two supported SSH hosts and check that each pane shows its own graphs concurrently. Change focus, close one pane, and confirm that the other continues updating. Verify transparency and full hover opacity in light and dark terminal themes, including 0% and 100% idle opacity. Open each Terminal tools tab at minimum window size, verify selected-pane actions and history, and close the sidebar to recover terminal width. WinRM monitoring should share its status and disconnect row.
- Split a terminal vertically and horizontally. Cancel the picker without creating a PTY; choose a saved host or Local Terminal; verify credentials, input, and resize independently. Change vault or close the target pane before completing selection and confirm the request is discarded.
- Open SFTP after vault load, switch vaults and lock a vault while a transfer is active. Verify stale operations are rejected and a fresh unlocked scope can connect.
- Test repeated short RDP failures, backoff cancellation, and a stable connection; verify the reconnect limit is enforced. Capture the actual disconnect reason for live-server failures.
- Test integrated Windows titlebar drag, minimize, maximize, restore, Snap, system close, dirty-draft guards, and mixed-DPI monitors. Verify native-chrome recovery mode and Linux compositor behavior. Confirm real application and CLI Event Log events after registration.

These regression checks require native acceptance; source changes alone are not sign-off.


### Compact workspace controls

- RDP/VNC: open each tools tab on the right, verify telemetry and all available actions, and confirm that no fixed toolbar or transfer strip takes canvas space. Open and close the overlay in Fit and Actual Size without resizing the window. Verify unchanged framebuffer scale, PTY rows and columns in terminal tabs, and no RDP dynamic resize request. Click inside the panel to confirm the covered desktop receives no input, and click the exposed canvas to regain remote input. Check Escape, fullscreen, reconnect and cancellation.
- Host editor: verify red required markers, conditional credential fields, and unmarked optional/inherited fields. Open the Connection Type and Identity combo boxes; verify floating options do not move form fields or Save/Cancel, selection closes the menu, and Escape dismisses it without losing the draft. Test incompatible identities and small windows.
- Collapse the sidebar: expand control remains at the top and Settings stays at the bottom.

## Discovery inline credentials

- With ordinary Google Drive sync enabled for a disposable personal vault, open a reviewed ESXi inventory and create an identity from Import settings. Check that Save and Cancel remain visible in a short window, and dismiss a validation error without losing the draft or moving the import controls off-screen. Confirm that the password is available only to this device, no consent changes, and import explains that the destination needs a non-synced personal vault.


### FIDO2 SSH enrollment

Native hardware acceptance is pending. With a FIDO-capable OpenSSH client and a disposable authorized SSH account, test a missing or unsupported authenticator, cancellation and timeout, successful local touch/PIN prompts, linking the resulting handle, first-contact host-key verification and a second touch for sign-in. Check that choosing a local hardware key never enables portable import or saves its PIN. Verify that protected enrollment offers no recording, collaboration, broadcast or snippet path.
