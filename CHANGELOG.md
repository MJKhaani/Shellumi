# Changelog

## Unreleased — next-release

- Add short transitions to navigation, inspectors, dialogs, setup steps and switches. Interface animations can be turned off in Settings → Appearance.

- Show setup choices in themed rows on the Finish page, with separate application and terminal theme names.

## 0.0.6-alpha — current release series

- Release the vault registry lock explicitly between registrations during multi-vault setup on Linux.
- Give JumpServer review rows and the asset scrollbar the remaining table height below the header.
- Reserve space for the JumpServer password-access OTP, keep Create identity visible in Discovery, and distinguish VMware HTTPS failures after a one-time TLS exception.
- Fix About Shellumi text wrapping one letter at a time beside the logo.
- Wire Cloud Providers in GPUI to live AWS, Azure, and DigitalOcean inventory, with an explicit review and local-vault import.
- Add read-only live cloud inventory clients for AWS EC2, Azure VMs, and DigitalOcean Droplets in core. Desktop and CLI live discovery are not wired yet.
- Add username/password, optional authenticator verification, and one-attempt TLS verification skip to Proxmox Discovery. Keep scoped API tokens and show missing guest IPs in review.
- Prevent Discovery card titles from collapsing, keep Connect inside its card, and render larger guidance artwork.
- Match Discovery provider cards and navigation across Self-Hosted and Cloud Providers; add illustrated guidance and aligned JumpServer sign-in cards.
- Keep Self-Hosted Discovery headings readable at narrow widths and show the JumpServer code field before sign-in, disabled until needed.
- Cisco CDP Multi-hop reviews SSH keys layer by layer before reading approved switches, then opens the consolidated inventory for explicit import.
- Match the JumpServer visual layout for vCenter, standalone ESXi, and Cisco CDP: clear Connect and Review stages, a scrollable result table, and a pinned import footer.
- Use Self-Hosted source cards and a guided JumpServer import with manual version selection, separate OTP prompts, reusable identity choices, and a scrollable Assets list with a pinned import footer.
- Sync encrypted Vault SSH keys through normal Google Drive sync in the Default Personal vault; leave File keys on their original device. Update all devices before syncing a Vault SSH key.
- Choose File or Vault for SSH key identities, show storage in the Keychain list and grid, and change it without replacing the identity. File remains device-local by default.
- Import supported OpenSSH Ed25519 and RSA keys without a file passphrase into an encrypted personal vault; keep OpenSSH temporary copies encrypted.
- Close idle SFTP browse connections when their workspace or pane closes, while preserving pending transfers.
- Filter Hosts groups by name, nested path, or matching tags and show matching hosts first.
- Restore Windows title-bar dragging without losing double-click maximize; draw the vault chevron without relying on a font glyph.
- Reauthorize SFTP after a successful Hosts refresh and show safe SSH startup failure categories instead of redacted diagnostic text.
- Complete the RDP audio companion handshake when no folder is shared, without redirecting devices.
- Support reliable dynamic RDP audio playback alongside static RDPSND, with channel and format negotiation diagnostics.
- Replace the JumpServer password toggle with an explicit import action and a count of hosts with and without saved passwords.
- Keep JumpServer sign-in switches on one line so they do not overlap the form.
- Compare authorized JumpServer account passwords on demand before choosing assets, without saving or displaying any passwords.
- Condense JumpServer credential review and group selected assets only when their actual username and password match.
- Keep JumpServer discovery controls in a compact column with aligned credential and asset actions.
- Use one compact, masked OTP input with visually grouped digits for JumpServer sign-in and password confirmation.
- Detect JumpServer product versions after sign-in and OTP, with a manual fallback and 3.10 LTS compatibility.
- Enable the Win32 threading definitions required by the tunnel supervisor in standalone Windows builds.
- Keep JumpServer inventory usable when list results repeat an ID; coalesce matching rows and flag conflicting records.
- Widen both JumpServer authenticator fields and report where inventory failed without logging secrets.
- Switch the title-bar sidebar button and keyboard shortcuts between full width and the compact icon rail, without hiding navigation.
- Review Google Drive backups before asking to unlock an existing Default Vault in Setup.
- Align JumpServer with Self-Hosted Discovery and add username/password sign-in with authenticator OTP when required.
- Add a categorized terminal-palette gallery with a pinned Settings live prompt preview; preserve existing palette choices.
- Trace RDP channel setup, first PCM, and local audio output milestones without recording audio samples.
- Run SSH port forwards as window-owned background workers, with listener state, redacted logs, and stop-before-vault-switch and delete behavior.
- Add experimental JumpServer discovery and reviewed SSH/RDP import, including account usage, group identities, and JumpServer OTP confirmation.
- Add an update dialog with release notes, cancellable verified downloads, deferred restart, and platform-specific installer handoff.
- Move the sidebar toggle before the Shellumi logo and restore native title-bar double-click behavior.
- Require a choice for every Drive conflict and show safe changed-field labels for hosts and identities.
- Keep Shell Integration on one scrollable Settings page and open the About license dropdown without moving the page.
- Add opt-in personal Google Drive sync at startup and at a configurable interval.
- Integrate About Shellumi into Settings and give Shell Integration a clearer setup flow with an optional script preview.
- Let eligible SSH panes start separate resource monitoring without reconnecting when the desktop client cannot share the foreground connection.
- Fix the starter import layout, add a package Inspector for creation and editing, and use a searchable package picker in snippet forms.
- Remove legacy snippets on demand in a personal vault without deleting any saved snippet packages.
- Add vault-owned OS and shell requirements for snippet packages, with active-pane filtering and manual terminal context when detection is unavailable.
- Preserve existing tag-based snippet groups as browseable and exportable package cards after upgrading.
- Start terminal monitoring promptly after SSH authentication without shortening the configured sampling interval.
- Redesign Snippets as a searchable inventory with a compact Inspector and reusable, vault-synced JSON packages.
- Read IOS XE platform memory without walking IOS pools, and keep CPU and network samples if the optional RAM probe stalls.
- Use compact IOS XE port counters and stream past unrelated Cisco CLI output without filling the monitor buffer.
- Keep Cisco background SSH connected when a resource sample is unrecognized, and distinguish output limits from parser failures.
- Check Google Drive before creating a default vault, verify older restores locally before publishing an upgrade, and keep fresh backups in a separate Drive history.
- Reuse one dedicated background SSH connection across monitoring polls rather than signing in for every sample.
- Save host and reusable login passwords in whichever encrypted personal vault owns them. Normal Drive sync includes saved passwords and supported groups, with no separate upgrade button. Retired OS login passwords are not read or migrated.
- Offer 12 optional read-only starter snippets for PowerShell, CMD, Bash, and Zsh in an empty personal vault.
- Keep only Open group, Edit, and Remove in the Group Inspector footer.
- Replace long group Inspector lists with counts and up to five frequently opened hosts.
- Add experimental IOS, IOS XE, and NX-OS resource monitoring through an isolated, trusted SSH CLI.
- Place Discovery tabs beside the title in the standard single-row inventory header.
- Tighten remote desktop telemetry rows, make the Quick Connect submit icon-only, and place filters before view options in Keychain, Known Hosts, and Session Logs.
- Keep the terminal monitoring lane and graph slots stable when the first sample arrives.
- Draw button icons from bundled vector artwork instead of an icon font.
- Move shell hook setup, prompt diagnostics, and autocomplete examples into the Shell Integration category in Settings.
- Dismiss session tools on canvas clicks, start new terminals with tools closed, and simplify remote desktop telemetry. Place Quick Connect beside Hosts view options with a compact popup.
- Make floating session tools more translucent and add a per-host separate SSH route for terminal resource monitoring.
- Use consistent terminal command buttons and let supported SSH sessions read saved Bash or Zsh history on demand.
- Generate hardware-backed FIDO2 SSH keys from Keychain using local OpenSSH prompts and device-local key handles.
- Reclaim the inventory sidebar in live sessions; center the empty Snippets and History states in floating tools.
- Move Quick Connect into Hosts and show validation errors beside the field.
- Give floating session tools a translucent surface and a font-independent close button; preview terminal themes with their actual colors.
- Show terminal, RDP, and VNC tools in a shared floating side panel without resizing the session. Move remote desktop controls, transfer status, and live telemetry out of the canvas layout.
- Show a dedicated File-to-Vault SSH key action in the identity inspector, including for older identities with blank optional credential fields.
- Keep Discovery errors dismissible and identity actions visible. Allow local password identities in personal vaults with ordinary Drive sync enabled.
- Show transparent CPU, RAM, and network graphs independently in each monitored SSH pane, with adjustable idle opacity and full visibility on hover.
- Move PTY actions, snippets, command history, and appearance into a collapsible terminal sidebar.
- Give live terminals more room with no repeated session title, compact action icons, smaller margins, and no empty notification footer.
- Open WinRM at a terminal-themed PowerShell prompt with remote location, scrollback, and session-only history. Keep the prompt visible and share SSH’s pane and toolbar layout.
- Keep the encrypted WinRM password when switching the same host and account between the default HTTP and HTTPS ports.
- Distinguish WinRM server trust, Kerberos, remoting endpoint, and listener failures without weakening Windows policy.
- Add explicit WinRM HTTP with encrypted messages and a saved, endpoint-bound setting for showing the HTTPS certificate exception action.
- Enable clipboard sharing in new interactive RDP and VNC tabs with an icon and a per-tab toggle.
- Move the one-attempt WinRM TLS exception into the Host Inspector and open saved-password sessions directly in a terminal-style tab.
- Complete RDP clipboard negotiation even when the local clipboard has no data.
- Let RDP users explicitly choose a read-only local folder instead of defaulting to Downloads or a temporary folder.
- Start the native RDP audio output stream explicitly and report actual playback status.
- Convert RDP audio to the local default output device’s native sample format, rate, and speaker channels.
- Add speaker and microphone sliders, offer copied files automatically to the foreground RDP tab on Windows and macOS, and close RDP and VNC tabs on explicit Disconnect.
- Search host groups by visible name or full path, and use the active vault instead of a separate host credential storage picker.
- Offer a one-attempt WinRM TLS certificate exception with an interception warning.
- Block clicks behind Inspector discard and delete dialogs, and render the Command Palette with one rounded surface.
- Open WinRM PowerShell sessions in workspace tabs on Windows instead of a separate window.
- Close untouched Inspector drafts without a discard prompt and resume the original page or editor after a confirmed discard.
- Keep the inventory visible beside the Inspector, move record actions into a compact footer, and add native SSH key browsing for Identity, Host and Group forms.
- Refine the ten desktop Inspectors with compact controls, shared segments, searchable identity selection, clearer sign-in and explicit credential replacement.
- Flatten Discovery into Self-Hosted, Cloud Providers, and Ansible tabs, with shared segmented source choices, searchable identity pickers, and explicit CDP neighbor review status.
- Give Infrastructure a consistent inventory layout with underlined tabs and keep provider setup and results on one page.
- Use interlocking Hosts path segments with Shellumi theme colors and shape-aware clicks.
- Remove the redundant invitation banner from Hosts. Use the team and profile button in the Hosts toolbar to invite members.
- Show the full nested group path in a clickable chevron bar in Hosts.
- Show subgroup labels in Hosts without repeating the parent name.
- Offer only RDP for Windows guests in Discovery and label guests whose OS is unknown.
- Match Discovery’s background to the Hosts view and add bulk selection for reviewed addresses.
- Fill the Discovery workspace with a virtualized VM list, address filters and multi-IP navigation; omit vCenter vCLS agents and suppress RDP for known non-Windows guests.
- Use a scrollable, editable IP picker in discovery results instead of inline address buttons.
- Request smaller vSphere inventory pages, cap address hints without failing discovery, and report the exact inventory limit if reached.
- Accept session-qualified vSphere inventory views and distinguish discovery errors by API operation.
- Share one Infrastructure page for Discovery and provider inventory, with a full-height review list.
- Review first-use SSH fingerprints for individual CDP neighbors and show inherited group logins without the internal username marker.
- Put Discovery above Session Logs with separate source and review sections, filterable results, and operating-system icons.
- Keep the Discovery import action visible, make Cisco SSH selection easier, and add a shortcut to the saved group.
- Show actionable CDP SSH failures and support switches that require a Cisco CLI session instead of SSH exec.
- Offer a VMware (vCenter and standalone ESXi) one-attempt TLS verification exception with an interception warning.
- Expose Discovery directly in the command palette and via the Integrations sidebar, and fix hidden Infrastructure inventory dialogs on Hosts and sessions.
- Fix Light and Midnight contrast for Diagnostics and Team Collaboration controls, notices, and status badges.

## 0.0.5-alpha

- Split setup into Appearance and optional Connection Options. Show SSH key review only when supported keys need a decision.

- Follow the OS appearance on the first setup screen and preview theme choices across the wizard before saving.
- Review undecided local SSH keys during setup and from the New Identity inspector, with explicit device-only, encrypted import, and ignore choices.

- Keep terminal theme buttons in place when selected and allow setup content to scroll above the fixed footer.

- Fill the available Replay area with the terminal, honor terminal appearance settings, and replace percentage buttons with a clickable, keyboard-accessible timeline.

- Use the standard inventory layout for Session Logs, with searchable Grid and List views and a replay-only Back action in the top toolbar.
- Make inventory navigation transitions, menus and inspectors more visible without animating live session surfaces; reduce motion in Settings → Appearance.

- Restore keyboard focus when closing the Command Palette, and hide terminal actions when no compatible session is active.

- Match inventory toolbars to Hosts: creation actions on the left, compact view controls with tooltips on the right.
- Use native serial connections on desktop and CLI, apply all saved framing, discover local devices, and reconnect only to a verified adapter.
- Preview custom terminal splits in Workspaces and save new workspaces only when they have more than one pane. Older single-pane workspaces are hidden in the desktop app without deleting their vault records.
- Identify groups that contain subgroups with a compact folder icon, without a subgroup count.
- Show a dismissible What’s New view with bundled release notes after an update.
- Keep the What’s New heading readable and release notes independently scrollable.
- Add WinRM HTTPS hosts and authenticated PowerShell commands on Windows, with optional encrypted personal-vault passwords and experimental CPU, RAM, and network graphs. Live Windows listener acceptance is pending.
- Add subtle menu, inspector, notice, selection and wizard transitions without animating terminal or remote-desktop content. Turn off interface motion in Settings → Appearance.
- Add an optional system tray icon and a separate keep-running option for the final window on Windows and macOS. Linux supports the icon on StatusNotifierItem desktops, without changing window closing.
- Add an experimental encrypted personal-vault import for passphrase-protected OpenSSH Ed25519 and RSA keys, manual credential backup and restore, and a protected direct SSH session. Preserve the encrypted pre-upgrade vault when moving to schema 37. Standard sync and team sharing do not carry these keys.
- Reuse the open vault and check saved SSH hosts in parallel when opening a workspace. Closing an active session tab started from an inventory returns to that view without closing other tabs.
- Match the Workspaces view toggle to other inventory toolbars, remove the desktop Duplicate action, and apply legacy SSH compatibility when reopening workspaces. Saved SSH panes use the same host-key checks as individual hosts.
- Review detected local OpenSSH keys in Keychain before creating identities. Link a file on this device or ignore its public fingerprint. Existing identities are preserved.

- Use separate centered SSH prompts for an unsaved or mismatched key. Allow a verified replacement of one ordinary per-user known-host entry after a credential-free check. Hide the Windows consoles for background legacy-algorithm checks.
- Add a device-local log-level picker under Settings → Diagnostics. Error remains the default; the dropdown applies changes immediately.
- Show a verification or error dialog for direct saved SSH hosts with modern and older OpenSSH prompts. Offer a one-time legacy compatibility retry only after a compatible transport negotiation failure, without changing host-key trust.

- Put a searchable Group picker above Username in the Host inspector. Create new groups with the host, reuse matching password identities in the same vault, and allow SSH/Mosh and RDP hosts to inherit a username. Create and select identities directly in the Group inspector. Native interactive acceptance pending.
- Show hosts from all nested subgroups when opening a group in Grid, List, or the group inspector. Group host counts include the entire subtree.
- Add credential-free SSH fingerprint verification before direct saved SSH sessions. First use asks for explicit approval; changed host keys are blocked without sending saved credentials.

- Experimental new shared team vault setup on the enrolled owner device, with restart-safe encrypted key submission and verified readback. A guarded shared editor writes nested groups, Password identities and RDP hosts using the current enrolled device.
- Add an explicit Google Drive credential backup in Settings and an isolated restore-by-code path in onboarding for the local default vault. Ordinary sync is unchanged. Native live-provider acceptance is pending.

- Add a staged, read-only personal Drive recovery adapter for a trusted first v3 publication. The integration fixture exercises key recovery, nested groups, and supported password credentials on a fresh receiving database; live Drive remains unchanged.

- Add an authenticated UUID-keyed Drive group inventory codec and detached two-receiver acceptance fixtures. Live nested-group synchronization is not enabled yet.

- Reject unsupported Drive snapshot formats before publishing and identify the backend that blocks extended group settings in the group inspector. Extended group cloud sync remains gated.
- Add an explicit local-only vault password option for RDP/VNC in the encrypted personal default vault, preserving existing Keychain credentials. Legacy backup/export and cloud sync cannot carry these passwords.

- Add compact, equal-width CPU, memory and network line graphs for supported SSH hosts. Direct ICMP checks now frame the OS logo in Grid and List with an expanding double heartbeat while the last ping is a reply. The independent device settings and wizard examples remain opt-in. Real-device acceptance pending.
- Keep names visible in the Hosts grid after moving reachability to the host logo.

- Match reachability frames for OS and protocol artwork in both host views. Label terminal monitoring Experimental and pause Cisco IOS / IOS XE resource collection.

- Add opt-in host logo detection for supported SSH systems and a bundled logo override in the Host Inspector.

- Add a Personalize step with app theme previews, a terminal palette preview, and optional legacy SSHv2 compatibility. Choices are saved on this device at setup completion.

- Add an opt-in experimental Windows portable installer helper. It waits for normal application exit, re-verifies a private package copy, extracts to a new versioned directory, and launches the updated executable without overwriting the previous installation or vault files. Native validation and startup-health rollback remain pending.

- Harden flat vault backup/Drive export and import with portable metadata and stable identity/host association, startup snippet name remapping, dependency ordering, rejection of duplicate/unsupported records, and SQL transaction rollback. Wizard restoration now consumes normalized authenticated records instead of retrying failed writes with another password. Extended cloud group synchronization and cross-store recovery remain gated.

- Harden incoming server records with transactional application, exact object binding and stable-ID-only host matching and tombstones. Identity deletion now blocks affected hosts rather than silently selecting inherited authentication; remote group dependencies are blocked until explicitly repaired. Extended remote group records remain gated. Verification pending.

- Add device-local release channel selection and opt-in startup update checks; retain signed metadata and reverify before opening the staged package folder. Fix Drive device-ID regression test import and clarify nested-group backup restrictions. Native installation remains gated.

- Wire a versioned authenticated extended-group local inventory backup into Settings; restore hosts, hierarchy, both identity roles and startup snippet associations into an empty matching vault without transferring device-local credentials. Reject unsupported linked entities instead of producing a partial backup. Publish local backup files without overwriting existing files. CI pending.

- Add optional Ed25519 release-manifest signing, compile-time public-key pinning and bounded streaming verified package downloads through About. Invalid packages are rejected and incomplete staging is cleaned. Signing provisioning and native installation/relaunch remain pending.

- Add schema-34 durable group UUIDs, preserve them on rename, and add vault-scoped portable graph export and atomic non-destructive merge. Generate random IDs for missing legacy host/identity identifiers without rewriting existing published IDs; persist a device-local Drive installation UUID instead of the shared desktop fallback. CI pending.

- Validate the complete group graph within local save transactions and add a versioned portable graph model with deterministic parent ordering and fail-closed dual identity resolution. Cloud integration remains gated.
- Add explicit About release discovery with semantic version and channel filtering and official platform package selection; add Ed25519 manifest and SHA-256 package verification primitives. Installation, signed publication and relaunch are not yet enabled. CI and native acceptance pending.

## 0.0.2-alpha

- Use the hover Shellumi logo in workspace chrome. Require and verify Windows executable icon embedding and assign the resource to native workspace windows. Add dedicated group browse and host connect icon buttons in grid/list inventory without opening the inspector. Native acceptance pending.

- Close unrelated inspectors on new terminal/workspace launch while protecting unsaved drafts. Live workspace capture preserves the captured layout and membership without a preset selector. Restore encrypted local backup controls in Synchronization settings instead of retaining an unused backup page.

- Open Session Logs directly as a responsive full-page recording browser/replay viewer, removing the intermediate Open recordings screen and preserving vault lock behavior.

- Route all active entity inspectors through shared theme resolution; use measured shared inspector composition on desktop pages and bound header text and footer layout. Native visual acceptance pending.

- Wire previously inert Keychain and Known Hosts view controls, implement independent alphabetical sorting and direct search, and separate refresh from sort. Use wrapping toolbars and bounded cards for smaller windows. Native acceptance pending.

- Use shared responsive terminal toolbar controls, expose named workspace capture from active terminals, apply theme tokens to host menus and invite dialog, and render invitation overlays immediately in Hosts and Terminal. Invitation entry no longer claims email dispatch without server confirmation.

- Capture live terminal layouts in a named workspace inspector, preserve portable split trees and ratios, and retain saved host IDs/protocols for SSH, Mosh, Telnet and serial restoration. Native acceptance and cross-version portability pending.

- Fix Windows OpenSSH key discovery using the native user profile and login username; recognize private-key headers without requiring a public-key sidecar. Never copy or log key material. Native acceptance pending.

- Add local nested host groups, parent selection, child navigation and distinct SSH/Linux and Windows/RDP group identities with transactional cycle checking and inherited defaults (schema 33). Portable backup and cloud sync for extended groups remain gated until safe identity remapping is implemented; CI and native acceptance pending.

- Add device-local default shell selection for local terminals, splits and workspace restoration; prefer PowerShell on Windows in Automatic mode. Native acceptance pending.

- Fix compact Quick Connect icon conversion and workspace inspector membership persistence, launch wiring, saved-host ID capture and stale-vault launch completion. Workspace native acceptance and exact arbitrary split-tree restoration remain pending.

- Route Windows custom titlebar drag grips through a queued native move command, keeping interactive controls separate. Accept the release OAuth client ID from a repository variable or secret and verify complete embedded Desktop OAuth configuration by running the built executable before packaging. Native drag and release packaging acceptance pending.

- Encode Space even when the platform omits printable key text; preserve Ctrl+Space. Focus the command palette input and observe query changes. Keep the inspector docked on compact supported windows and use an icon-only Quick Connect popup with focus-loss dismissal. Regression tests added; compilation and native acceptance pending.

## 0.0.1-alpha

- Open group inspectors directly on card selection; use shared semantic theme colors for group controls and command palette. Persist sidebar collapse and device-wide application preferences independently from vault security policies. Display persisted Drive consent and reject incomplete Desktop OAuth configuration before authentication. CI and native acceptance pending.

- Expose New group and Group details in Hosts, replace the legacy group context menu, preserve group tags and selection on rename, and reject invalid ports and duplicate group creation. Harden HTTP/OAuth Debug formatting and move manual Drive OAuth refresh off the UI thread. Automated and native acceptance pending; automatic Drive scheduling is not enabled.

- Give the remote desktop workspace independent keyboard focus and an explicit GPUI hitbox; add secret-free input progress counters at the UI and RDP engine queue boundary. Live mouse and keyboard acceptance remains unverified.

- Clear the redundant RDP Client Info auto-logon flag while retaining CredSSP and TLS; mitigate the Windows disconnected-session logon hang at the blue Please wait screen. Add safe frame-progress diagnostics and verify the effective connector settings in a regression test. TLS-only hosts may require interactive Windows sign-in. Live verification pending.

- Start RDP at the configured resolution with local Fit scaling; live automatic resolution changes are opt-in for each transport. Quarantine unacknowledged resize requests and show a reconnect hint instead of queuing more negotiations. Log confirmed framebuffer dimensions without packet or credential dumps. Live Windows login/resize acceptance remains pending.

- Prevent third-party protocol, storage and HTTP tracing from reaching diagnostic sinks at any verbosity; reject structured secret fields in application tracing. Disable IronRDP bulk compression as a compatibility workaround for upstream #1193 and stop retrying FastPath decode errors. Avoid startup Hosts flash and late navigation on refresh. Normalize RDP/VNC connection cards and SFTP host picker styling; use the existing infrastructure icon pair for Overview. Native and live RDP acceptance pending.

- Repair clipped combo labels, inspector header/footer colors, SFTP empty CTA and tab/endpoint styling. Add responsive settings rows, scoped scroll positions, one save-status surface, grouped steppers, and hide server-only actions for local vaults. Replace terminal split list with a searchable, bounded host picker and pinned local shell; use one RDP reconnect surface. Native UI acceptance pending.

- Stop RDP automatic retries on explicit graceful server termination, including session takeover. Reject overlapping IronRDP runners for the same endpoint/account until the prior runner exits. Prevent SSPI and IronRDP connector credential-bearing logs from reaching stderr or native logging even with debug enabled. Live Windows session takeover verification pending.

- Consolidate initial vault reads (groups, preferences, team and enrollment metadata) into the existing encrypted store; remove redundant refreshes on startup, unlock and switch. Reuse the active store for Personal registry journal checks. Addresses startup database-open fan-out observed before a macOS SIGILL; native root cause remains unconfirmed. Remove unused OAuth import.

- Repair button contrast across application schemes with paired state palettes, shared legacy/toolbar controls, and theme-aware Hosts invitation banner. Add contrast regression tests; native visual acceptance pending.

- Add device-wide application color scheme selector (system, graphite, light, midnight) through the shared theme presentation layer. Native visual acceptance pending.

- Restore Overview and Workspaces sidebar navigation, default new preferences to Overview, add icon-based settings groups and terminal ANSI palettes, move font notices to About Shellumi, and expose direct Google Drive PKCE authentication. Native acceptance pending.

- Settings foundation: category search, isolated category reset, separate security and recording pages, terminal Nerd Font family selector and line-height preference; use one effective family for rendering and cell measurement. CI and native verification pending.

- Align crate versions and packaging defaults with the initial alpha release.

## 0.0.8-alpha

- Remote desktop: re-resolve saved credentials on explicit reconnect and give background tabs a separate first-image drawing deadline when activated; native acceptance remains pending.

### Remote desktop connection and canvas
- Resolve saved credentials before launching RDP and VNC attempts, guard duplicate Connect, and use compact, scrollable connection panels.
- Draw validated, epoch-tagged remote frames from actual GPUI canvas bounds and report a bounded first-frame wait.
- Allow fixed RDP resolution presets without canvas measurement. Keep viewport-based requests tied to fresh geometry.

### Permanent GPUI Test Lifecycle & CI Remediation
- **Linux GPUI Event Loop Shutdown Ordering (`gpui` 0.2.2 & `calloop` 0.13.0):** Identified and resolved deterministic event-loop hang where synchronous `cx.quit()` during launch callbacks set Calloop's stop signal before `EventLoop::run()` commenced, which Calloop unconditionally cleared upon entry. Refactored harnesses to schedule test execution and termination from a foreground-dispatched task (`cx.spawn(...) -> async_cx.update(...)`), ensuring Calloop has begun event processing before receiving the stop signal.
- **Elimination of In-Process Watchdog Workarounds:** Removed all 30-second sleep threads (`std::process::exit(0)`) and direct forced process exits across `gpui_onboarding_harness`, `gpui_sftp_harness`, and `gpui_terminal_harness`. All tests now terminate via natural GPUI event-loop shutdown and normal process return with status 0.
- **Shared Test Lifecycle Infrastructure & Diagnostic Contract (`harness_runner.rs`):** Implemented a unified harness runner with isolated ephemeral credential storage, temporary data roots, typed execution mode (`HarnessMode::Headless` vs `HarnessMode::Graphical`), panic-catching test case ledgers, and standard progress markers (`HARNESS_START`, `APP_INITIALIZED`, `FOREGROUND_TASK_STARTED`, `CASE_STARTED`, `CASE_PASSED`, `ASSERTIONS_COMPLETED`, `CLEANUP_COMPLETED`, `QUIT_REQUESTED`, `EVENT_LOOP_RETURNED`, `HARNESS_PASS`).
- **External Test Supervisor (`scripts/gpui-supervisor.py` & `scripts/run-gpui-harness.sh`):** Introduced a repository-tracked test supervisor enforcing wall-clock execution deadlines strictly after compilation, preventing cold compile times from triggering timeouts, managing process groups to eliminate orphaned child/PTY processes, and verifying test completion markers.
- **Dedicated Headless and Graphical CI Test Matrix:**
  - Headless mode exercises domain models, controllers, route navigation, and buffer models without display server dependencies.
  - Graphical mode exercises actual window creation across 760×540, 820×600, and 920×640 viewports, IME text input, and native clipboard roundtrips.
  - Linux CI executes graphical suites under `xvfb-run -a -s '-screen 0 1440x900x24'` with explicit failure (G09) if the display backend is unavailable.
- **GPUI Lifecycle Minimal Reproduction Fixture (`gpui_lifecycle_repro`):** Validated G01 (supervisor detection of sync quit timeout on Linux headless) and G02 (10 consecutive iterations of foreground-scheduled natural event-loop shutdown).
- **CI Workflow Concurrency & Step Timeouts (`.github/workflows/ci.yml`):** Configured top-level workflow concurrency with `cancel-in-progress: true` and per-job bounded timeouts.

### First-Run Onboarding Redesign, Migration Recovery & Google Drive OAuth
- **Application Lifecycle & Retryable Launch Coordinator (`shellumi-app` & `shellumi-core::onboarding`):** Implemented monotonically increasing launch attempt tracking (`LaunchAttemptId`, `LaunchStage`), reusable completion callback, bounded 15s watchdog timer for readiness resolution, isolated failure cleanup preventing orphan windows, and explicit stage diagnostics (`E_LAUNCH_WINDOW`, `E_LAUNCH_STORAGE`, `E_LAUNCH_TIMEOUT`) with a dedicated "Retry Launch" UX.
- **SFTP Pipelined Cancellation & Channel Recovery (`shellumi-core::sftp`):** Resolved channel corruption after upload and download cancellation by adding bidirectional in-flight packet accounting and bounded drain logic across both pipelines, ensuring remote/local staging cleanup, preserved destination integrity, and clean follow-up channel operations.
- **Google OAuth Status Model, Provenance & Refresh Durability (`shellumi-core::sync`):** Implemented typed `AuthorizationStatus` and `DriveHealth` state models, enforced immutable client ID provenance on stored token bundles (rejecting unverified legacy tokens without provenance), enforced refresh persistence error propagation, and preserved retry scan affordances during discovery failures.
- **CI Shell Portability (`.github/workflows/ci.yml`):** Resolved Windows PowerShell syntax parser error by isolating the native macOS SSH/SFTP acceptance step and using `shell: bash` for cross-platform test steps.
- **Typed Onboarding Inventory & Route Resolver (`shellumi-core::onboarding`):** Replaced conflated installation detection with `InstallationInventory`, `resolve_onboarding_route`, `OnboardingController`, `OperationState`, and versioned v2 `SetupState` checkpoints so interrupted migrations or stale checkpoints never fall through to a missing-manifest unlock prompt.
- **Dedicated GPUI `SetupWizardView` Window (`shellumi-app`):** Replaced the full-window 1440×900 modal overlay with a dedicated 920×640 (min 760×540) native window featuring platform-safe macOS traffic-light insets, typed `IconName` assets, definite column widths, `TextInput` content-mask clipping and horizontal scroll, distinct `error_notice` styling, `CloudRestore` and `AdditionalVaults` pages, and clean handoff to the main workspace on completion.
- **Supervised Out-of-Process Migration Worker (`shellumi-app::migration_worker`):** Runs legacy migration in an isolated `--migration-worker` subprocess over private stdin/stdout IPC with live `MigrationProgressEvent` streaming, fingerprint-bound `LegacyDiscardEngine` confirmation, and WAL-checkpointed transactional fresh vault creation.
- **Legacy Migration & Crash-Safe `LegacyDiscardEngine` (`shellumi-storage`):** Separated source and destination credentials in `MigrationEngine`, enforced portable manifest creation for onboarding, added `HostStore::open_existing_with_key` (never creating missing DBs during unlock), and implemented `LegacyDiscardEngine` with explicit `DELETE` confirmation, verified offline backup, and crash-safe quarantine/purge journaling.
- **Google Drive OAuth Lifecycle (`shellumi-core::sync` & `.github/workflows/release.yml`):** Added `resolve_google_oauth_config` (supporting packaged build-time credentials, dev env vars, and advanced self-build overrides without `shellumi-desktop` fallback), cancellable loopback callback handling, browser-launch error fallback with copyable sign-in URL, and optional desktop client secret support.

### Remote desktop P0 safety work (partial)
- Preserve runtime clipboard restrictions across RDP and VNC reconnects. Apply RDP clipboard policy before backend registration and retain view-only drive and microphone revocations across attempts.
- Allocate recovery tickets in the coordinator, reject stale identities and unexpected input epochs, preserve queued commands on duplicate coordinator binding, and close a saturated transport rather than creating an untracked policy recovery epoch.
- Recheck ordinary RDP input at IronRDP sender admission and request disconnect if a current recovery or view-only acknowledgement cannot be delivered.
- Terminate an RDP attempt on input sender failure and prevent failed download creation from deleting an unowned collision. Remaining P0 safety and acceptance work is tracked in [remote desktop acceptance](docs/qa/remote-desktop-acceptance.md).

### Two-Server, Two-Client Integration Verification (Increment 8)
- **Multi-Server & Multi-Client Full-Lifecycle Topology:**
  - Automated integration test suite validating end-to-end compatibility across two independent self-hosted servers (`Server Alpha` at `inst_alpha` and `Server Beta` at `inst_beta`) and two distinct clients (`Client 1 / Device 1 / Alice` on macOS and `Client 2 / Device 2 / Bob` on Linux).
  - Validated independent server capabilities negotiation (`/api/v1/capabilities`), protocol version checking, and verified server instance ID binding preventing cross-server token misuse or spoofing.
- **Challenge-Response Device Enrollment & Credential Isolation:**
  - Cryptographic challenge-response enrollment (`/api/v1/devices/challenge` and `/api/v1/devices`) verifying Ed25519 signing signatures over `shellumi-device-challenge:{nonce}` and registering X25519 agreement public keys.
  - Strict credential isolation verified: authentication tokens and device signatures registered on Server Alpha are strictly rejected on Server Beta (HTTP 401/403).
- **Multi-Window Vault Binding & Local Inventory Scoping:**
  - Concurrent application windows bound to independent remote vaults on different servers maintain completely isolated Turso database query scopes (`HostStore`).
  - Verified that concurrent insertion of identically named hosts (`bastion.corp`) across windows results in zero cross-contamination of endpoints (`10.0.0.1:22` vs `192.168.1.1:2222`), tags, or credentials.
- **Zero-Knowledge E2EE CAS Synchronization & Convergence:**
  - Client-side AES-256-GCM envelope encryption with 256-bit DEKs, whole-envelope SHA-256 digest computation, and Ed25519 mutation signing over canonical preimages.
  - Convergence verified: Alice commits record to Server Alpha; Bob fetches change feed (`fetch_changes`) and obtains identical decrypted payload.
- **Optimistic Concurrency Control (OCC) & Revision Conflict Handling:**
  - Concurrent commit attempts based on stale revisions return HTTP 409 `REVISION_MISMATCH` with detailed conflict payloads, preventing silent overwrites and preserving local dirty mutations.
- **Tombstone Deletion & Change Feed Propagation:**
  - Deletions committed as signed tombstones with empty ciphertext digests, propagated via change feeds, and verified to remove entries from active snapshot views.
- **HTTP 410 Cursor Expiration & Full Snapshot Recovery:**
  - Verified fallback mechanism: when a client's delta cursor expires (HTTP 410 `CURSOR_EXPIRED`), client triggers full snapshot recovery (`fetch_latest_snapshot`) to reconcile state.
- **Reconnection Idempotency Protection:**
  - Replaying identical batch commit requests with duplicated `idempotency_key` returns cached responses without advancing sequence numbers or duplicating mutations.
- **Team Sharing, X25519 Key Wrapping & Forward-Secure Revocation:**
  - Rotating key epoch to 2 wraps fresh DEK for Bob via `wrap_dek_for_recipient` and Bob successfully decrypts via `unwrap_dek_for_device`.
  - Member revocation: Alice rotates to epoch 3 without Bob; Bob is immediately locked out from committing mutations (HTTP 403 `STALE_EPOCH`) and cannot decrypt new records.
- **Live Encrypted Terminal Collaboration Relay & Writer Fencing:**
  - Verified live encrypted PTY streaming, participant input forwarding, monotonic `lease_token` arbitration (stale keystroke rejection with HTTP 409 `STALE_LEASE_TOKEN`), emergency host control revocation, and session termination (subsequent actions returning HTTP 410).
- **Cryptographic Memory Zeroization:**
  - Memory zeroization validated via `zeroize::Zeroizing` for DEKs, private keypairs, and session secrets across all client lifecycles.
- **Automated Verification Harness:**
  - Implemented end-to-end integration test in `crates/shellumi-app/src/tests/real_server_verification.rs`.

### Encrypted Terminal Collaboration with Single-Writer Fencing & E2EE Relay (Increment 7)
- **Zero-Knowledge Ephemeral Session Encryption & AAD Monotonic Framing:**
  - Implemented client-side generation of ephemeral AES-256-GCM session keys (`generate_collab_session_key`) protected by `zeroize::Zeroizing`.
  - Implemented monotonic authenticated associated data binding (`shellumi-collab-v1:{session_id}:{sequence}`) on every frame via `encrypt_collab_frame` and `decrypt_collab_frame`, completely sealing payload, sequence index, and session scope against replay and tampering.
  - Implemented participant key wrapping and unwrapping (`wrap_collab_key_for_participant` / `unwrap_collab_key_for_participant`) using ephemeral X25519 Diffie-Hellman + HKDF-SHA256 (`shellumi-collab-wrap-salt-v1`) + AES-256-GCM.
- **Protocol v1 Collaboration Relay Client Endpoints:**
  - Added collaboration endpoints to `ShellumiServerClient`:
    - `POST /api/v1/collab/sessions`: `create_collab_session` with title, mode (`controllable` vs `read_only`), and TTL.
    - `GET /api/v1/collab/sessions`: `list_collab_sessions`.
    - `GET /api/v1/collab/sessions/{id}`: `get_collab_session`.
    - `GET /api/v1/collab/sessions/{id}/participants`: `list_collab_participants`.
    - `POST /api/v1/collab/sessions/{id}/participants`: `enroll_collab_participant` with role and wrapped key.
    - `POST /api/v1/collab/sessions/{id}/control/grant`: `grant_collab_control` designating active writer and advancing `lease_token`.
    - `POST /api/v1/collab/sessions/{id}/control/revoke`: `revoke_collab_control` immediately returning control to host with new `lease_token`.
    - `POST /api/v1/collab/sessions/{id}/terminate`: `terminate_collab_session` terminating session with 410 enforcement.
    - `POST /api/v1/collab/sessions/{id}/frames`: `send_collab_frame` submitting encrypted envelopes.
    - `GET /api/v1/collab/sessions/{id}/poll`: `poll_collab_frames` with cursor-based pagination.
- **Monotonic Fencing Tokens & Single-Writer Keystroke Arbitration:**
  - Single-writer role policy strictly enforced via monotonic `lease_token`: token starts at 1 and increments on every writer transfer and emergency revocation.
  - Keystroke submissions are validated against active `lease_token`; stale or mismatched tokens are rejected client-side and return HTTP 409 `STALE_LEASE_TOKEN` server-side.
  - Emergency host revocation immediately advances `lease_token` and restores host authority without race conditions.
- **Desktop GPUI Terminal Integration:**
  - Enhanced `multiplayer-control-strip` in `crates/shellumi-app/src/app_render.rs` with live E2EE relay status badges (`🔒 E2EE Relay · Lease #X`), participant counts, and active writer badges.
  - Added background PTY output streaming (`broadcast_collab_output`) encrypting terminal output chunks and sending `CollabFrameType::Output` to the relay.
  - Added writer input forwarding (`forward_collab_input`) encrypting keystrokes and sending `CollabFrameType::Input` to the relay.
  - Added relay polling & frame dispatching (`poll_server_collab_relay` and `handle_polled_collab_frames`), injecting decrypted input into host PTY and updating non-host terminal screens.
- **Automated Unit & Integration Test Coverage:**
  - Added comprehensive test suites in `crates/shellumi-core/src/server/tests.rs` (crypto roundtrip, AAD tampering detection, X25519 key wrapping, endpoint mock tests, and fencing token validation).
  - Added integration test suite in `crates/shellumi-app/src/tests/collaboration.rs` testing the full multi-party lifecycle from session creation, enrollment, encrypted PTY streaming, lease token transfer, writer input forwarding, emergency host revocation, and session termination.

### Multi-Window Vault Binding & Concurrent Window Lifecycle (Increment 2)
- **Multi-Window Vault Binding in One Instance:**
  - Independent concurrent application windows spawned via `open_vault_in_new_window`, `Cmd+Shift+N`, the Command Palette (`vault:open-new-window` / `vault:open:{id}`), or the vault dropdown menu quick-window buttons (`🗗`).
  - Strict vault scoping per window: `active_vault_id`, `active_vault`, and independently scoped storage queries (`load_hosts`, `load_identities`, `load_workspaces`, `list_snippets`, `list_groups`).
  - Dynamic window title rendering matching context: `Shellumi — {vault_name}` for local vaults and `Shellumi — {vault_name} ({server_url})` for remote vaults.
  - Initial startup window title correctly reflects the default local vault: `Shellumi — Personal`.
- **Visible Vault & Server Context in GPUI Desktop UI:**
  - Added visible server host badge (`🌐 {server_host}`) in the pinned top action bar next to the sync badge for remote vaults, enabling instant visual distinction of active connection context across multiple windows.
  - Added live sync badge (`☁️ Synced` / `🔄 Syncing…`) and manual delta sync trigger (`↻`).
  - Enhanced vault dropdown list with server connection URL previews, lock indicators, and per-vault `🗗` buttons to spawn independent windows directly.
- **Window Lifecycle, Scoped WebSocket Broker & Cancellation:**
  - Bound Phase 11 WebSocket notification client (`ShellumiWsClient`) to individual window instances.
  - Implemented `Drop for ShellumiWsClientInner` to ensure atomic broker shutdown and connection teardown as soon as a window is closed or its vault is switched.
  - Automatically initiates background delta synchronization and event listeners when opening a window bound to a remote vault.
  - Independent window lifecycles: closing one window terminates only its scoped connections without impacting other active windows or terminating the process prematurely.
- **Automated Multi-Window & Isolation Tests (`crates/shellumi-app/src/tests/multi_window.rs`):**
  - Added end-to-end multi-window test suite verifying:
    - Simultaneous company vaults binding (`Alpha Infrastructure` and `Beta Production`) alongside local `Personal` vault.
    - Mutation and inventory isolation with identical host names (`bastion`) across concurrent vaults.
    - Group, snippet, and workspace namespace isolation across concurrent company vaults.
    - Per-vault pending mutation queue isolation and non-interfering commit acknowledgments.
    - Window lifecycle independent WebSocket client shutdown and task isolation.
    - Command Palette and dropdown window spawning action registration.

### Shellumi Server Protocol v1 & Phase 11 Desktop Integration
- **Server Protocol v1 Wire Contract & Security Implementation:**
  - Implemented complete wire protocol v1 client (`ShellumiServerClient`) supporting capabilities negotiation (`/api/v1/capabilities`), system limits, and authentication lifecycle (`/api/v1/auth/login`, `/api/v1/auth/refresh`, `/api/v1/auth/logout`).
  - Implemented cryptographic challenge-response device enrollment (`/api/v1/devices/challenge` and `/api/v1/devices`): server issues random nonce, client signs canonical `shellumi-device-challenge:{nonce}` with Ed25519 signing key and enrolls both Ed25519 signing public key and X25519 key agreement public key.
  - Implemented end-to-end encryption (`aes256gcm_dek_v1`) with random 256-bit DEKs and canonical whole-envelope SHA-256 digest binding (`compute_ciphertext_digest`) over length-prefixed suite, nonce, salt, iterations, AAD, and ciphertext.
  - Implemented signed CAS commits: mutations sealed in zero-knowledge envelopes, signed with Ed25519 over canonical preimage format (`shellumi-v1-mutation:{vault_id}:{object_id}:{entity_type}:{expected_revision}:{deleted}:{key_epoch}:{device_counter}:{ciphertext_digest}`).
  - Added batch idempotency keys and replay protection, cursor-based delta change feeds (`/api/v1/vaults/{id}/changes`), and automated full snapshot recovery on HTTP 410 cursor expiration.
- **Storage & Schema Upgrade (Migration 21):**
  - Upgraded Turso schema version to 21 with transactional migrations:
    - Added `server_instance_id` and `device_agreement_key` to `vault_server_connections`.
    - Added `active_key_epoch`, `dek_envelope`, and `sync_provider` to `vault_contexts`.
    - Added `idempotency_key`, `key_epoch`, and `device_counter` to `vault_mutations`.
    - Added `active_key_epoch`, `conflicted_object_id`, and `conflict_details` to `vault_sync_state`.
  - Added multi-server and multi-vault isolation: verified server instance ID checking preventing silent database reinitialization overwrites.
  - Implemented client-side X25519 DEK wrapping and unwrapping (`wrap_dek_for_recipient` / `unwrap_dek_for_device`) with ephemeral Diffie-Hellman + HKDF-SHA256 + AES-256-GCM.
  - Implemented automated key epoch rotation (`RotateKeyEpochRequest`) and revision conflict detection with local preservation of conflicting mutations.
- **Phase 11 WebSocket Notification Broker:**
  - Created pure-Rust `ShellumiWsClient` connecting to `/api/v1/events/ws` with Bearer authorization and `X-Device-Id` headers.
  - Multi-vault subscriptions (`subscribe_vaults` / `unsubscribe_vaults`), ping/pong heartbeats, and jittered exponential backoff auto-reconnection.
  - Live event dispatching (`SyncNotificationEvent::VaultChanged`, `KeyRotated`, `AccessRevoked`) triggering debounced REST reconciliation.
- **Desktop GPUI Integration (`shellumi-app`):**
  - Updated Settings view with dedicated "Synchronization" panel surfacing active vault scope, sync provider, sync status, device enrollment card, live WebSocket connection status badge, and team key rotation triggers.
  - Wired global sync actions (`trigger_sync`) to dynamically dispatch to `sync_active_vault` when a remote server vault is active, while preserving direct Google Drive and local-only modes.
  - Connected conflict modal to server revision conflicts and wired team modal key rotation to remote server API.
- **Comprehensive Automated Testing:**
  - Verified 207 tests in `shellumi-core`, 43 tests in `shellumi-storage`, 68 tests in `shellumi-app`, 25 in `shellumi-terminal`, and 38 in `shellumi-vnc`.
  - Zero compiler warnings and clean `cargo clippy --workspace --all-targets -- -D warnings`.

### Release Packaging & Documentation Polish (Phase 8)
- **Crate & Manifest Version Synchronization:**
  - Synchronized all 8 workspace crates (`shellumi-core`, `shellumi-terminal`, `shellumi-storage`, `shellumi-cli`, `shellumi-app`, `shellumi-remote-desktop`, `shellumi-vnc`, `shellumi-rdp`) and `Cargo.lock` to `0.0.8-alpha`.
  - Updated macOS packaging configuration: `packaging/macos/Info.plist` (`CFBundleShortVersionString` set to `0.0.8-alpha`, `CFBundleVersion` set to `6`) and `packaging/macos/build-dmg.sh` fallback version set to `0.0.8-alpha`.
  - Updated Linux Debian packaging: `packaging/linux/build-deb.sh` fallback version set to `0.0.8-alpha` and `packaging/linux/debian/control` version bumped to `0.0.8~alpha` with updated package description reflecting the new native Remote Desktop engine.
  - Validated GitHub Actions release workflow (`.github/workflows/release.yml`) cross-crate version parity check (`crates/*/Cargo.toml`).
- **Comprehensive Remote Desktop User & Administrator Guide (`docs/REMOTE_DESKTOP_GUIDE.md`):**
  - Authored a dedicated, in-depth guide covering the full Remote Desktop subsystem.
  - Detailed connection workflows and parameter setup for both RDP and VNC.
  - Documented Trust-On-First-Use (TOFU) TLS and VeNCrypt certificate fingerprint verification, SHA-256 fingerprint pinning, and Man-in-the-Middle alert handling.
  - Documented display configuration, fixed presets, and dynamic resolution resizing (MS-RDPEDISP) with viewport synchronization and High-DPI / Retina scaling.
  - Documented bidirectional clipboard synchronization and chunked streaming file copy & paste (CLIPRDR) between host and remote sessions, including directory traversal sanitization.
  - Documented high-fidelity audio playback (RDPSND) and upstream microphone capture (MS-RDPEAI), including format negotiation (PCM 16-bit 44.1/48 kHz) and HUD volume/gain controls.
  - Documented shared drive and directory redirection (RDPDR) mounting local folders as network shares (`\\tsclient\<drive_name>`) with sandbox boundaries.
  - Documented network resilience, drop detection, exponential backoff retries, and canvas state retention.
  - Documented the live diagnostics HUD overlay and telemetry interpretation.
- **Repository Documentation Synchronization:**
  - Updated `README.md` version badges, current milestone description, key feature highlights, and the "What Works in Alpha" capability table.
  - Updated `PROJECT.md` current milestone header.
  - Updated `docs/FEATURE_MATRIX.md` milestone header.
  - Updated `docs/GUI_STATUS.md` milestone header and refreshed Remote Desktop entry to reflect the completed native pure-Rust implementation.
  - Updated `docs/ROADMAP.md` milestone header and Phase 8 release packaging increment.

## 0.0.7-alpha

### Network Resilience & Automatic Reconnection Architecture (Phase 7)
- **Configurable Reconnection Policy (`ReconnectPolicy`):**
  - Added structured reconnect policy with configurable `enabled`, `max_attempts` (default: 5), `initial_delay_ms` (1000ms), `max_delay_ms` (15000ms), and `backoff_multiplier` (2).
  - Implemented overflow-safe exponential backoff computation (`compute_delay(attempt: u32) -> Duration`) with exponential clamping.
  - Added `ReconnectPolicy::disabled()` for immediate fail-fast error reporting when auto-reconnect is not desired.
- **Session Lifecycle State Machine Updates:**
  - Added `SessionState::Reconnecting { attempt: u32, max_attempts: u32, delay_ms: u64 }` with `is_reconnecting(&self)` helper.
  - Validated state transitions: legal transitions from `Connected` or `Connecting` into `Reconnecting`, and from `Reconnecting` into `Connecting`, `Disconnected`, or `Error`.
  - Automatically resets attempt counter to 0 upon reaching an active `Connected` state, giving fresh retry attempts for subsequent transient disconnects.
- **Resilient Protocol Runners:**
  - **VNC (`crates/shellumi-vnc`):** Wrapped RFB socket session driver in exponential backoff retry loop; handles socket drop/clean disconnect distinction, backoff sleep, and user cancellation during delay.
  - **RDP (`crates/shellumi-rdp`):** Structured RDP session runner around `run_rdp_session_attempt` with clean thread and virtual channel resource reclamation, exponential backoff, and retry exhaustion handling.
- **Desktop UI Integration (`crates/shellumi-app`):**
  - Added `RemoteDesktopStatus::Reconnecting { attempt: u32, max_attempts: u32 }`.
  - Session toolbar reflects reconnection progress with an amber status pill (`🔄 Reconnecting (attempt x/y)…`) and dynamic action button (`⏹ Cancel Reconnect`).
  - Seamless canvas retention: preserves last valid `FramebufferSnapshot` across connection interruptions with an unobtrusive floating amber banner (`⚡ Connection interrupted. Reconnecting (attempt x/y)…`).
  - Graceful cancellation: clicking `⏹ Cancel Reconnect` immediately aborts active retry timers and cleanly transitions to `Disconnected`.
- **Comprehensive Real-Server & Loopback Acceptance Testing:**
  - Added real TCP loopback resilience test suite in `crates/shellumi-vnc/tests/vnc_session_test.rs` validating automatic recovery after unexpected socket drop, reconnect event sequence, frame resumption, retry exhaustion, and user cancellation during retry delay.
  - Added RDP resilience integration test suite in `crates/shellumi-rdp/tests/resilience_tests.rs` verifying backoff mathematics, exhaustion transition, cancellation during backoff, and disabled policy behavior.
  - Added UI lifecycle tests in `crates/shellumi-app/src/tests.rs` for `RemoteDesktopStatus::Reconnecting`.


### Microphone and Audio Input Redirection over MS-RDPEAI
- **Authentic MS-RDPEAI Virtual Channel:** Integrated Microsoft Remote Desktop Audio Input Redirection Virtual Channel Extension (`[MS-RDPEAI]`) in pure Rust using `ironrdp-dvc` on the `"AUDIO_INPUT"` Dynamic Virtual Channel (DVC).
- **Native Hardware Audio Capture via `cpal`:**
  - Implemented real-time audio capture from default host input device (CoreAudio on macOS, ALSA on Linux, WASAPI on Windows) running on dedicated capture threads.
  - Dynamically scales captured 16-bit signed PCM audio samples across little-endian byte buffers with overflow-safe clamping and gain boost (0..=200%).
  - Immediate muting zeroes out sample buffers while keeping the virtual channel streaming stream active without server desynchronization.
- **Protocol PDUs & Format Negotiation:**
  - Implemented `AudioFormatEntry` representing standard `WAVEFORMATEX` headers, offering 16-bit linear PCM at 44.1 kHz and 48 kHz in stereo and mono.
  - Implemented `RdpeaiPdu` serialization and parsing conforming to MS-RDPEAI (§ 2.2.1 - § 2.2.3): Version (`MSG_SNDIN_VERSION` = 0x01), Formats (`MSG_SNDIN_FORMATS` = 0x02), Open / Open Reply (`MSG_SNDIN_OPEN` = 0x03, `MSG_SNDIN_OPEN_REPLY` = 0x04), Data (`MSG_SNDIN_DATA` = 0x06), and Format Change (`MSG_SNDIN_FORMATCHANGE` = 0x07).
  - Implemented `ShellumiRdpeaiClient` implementing `ironrdp_dvc::DvcProcessor` attached via `ironrdp_dvc::DvcClientProcessor::register`.
- **UI & Telemetry Controls:**
  - Added microphone toggle button (`🎙️ Mic / 🎙️❌ Mic Muted / 🎙️ Mic (active)`) and input gain controls (`🎙️ -` `100%` `+ 🎙️`) in the remote desktop session toolbar.
  - Added live MS-RDPEAI telemetry rows (`Microphone (MS-RDPEAI)`, `Microphone Input Format`, and `Microphone Data Sent`) to the Live Protocol Diagnostics HUD.
  - Added `Microphone (MS-RDPEAI)` technical specification row in the session connecting and loading card.
- **Automated Verification:** Added test suite (`crates/shellumi-rdp/tests/microphone_tests.rs`) covering PCM format encoding/decoding, PDU wire serialization, server message parsing, `MicrophoneControlState` gain scaling/muting, client lifecycle handshake, and deterministic test audio chunk injection. Added UI state tests in `crates/shellumi-app/src/tests.rs`.

### Local Drive and Directory Redirection over RDPDR (MS-RDPEFS)
- **Authentic MS-RDPEFS / RDPDR Virtual Channel:** Integrated Microsoft Remote Desktop File System Virtual Channel Extension (`MS-RDPEFS` / `RDPDR`) in pure Rust using `ironrdp-rdpdr` (0.7.0) and `ironrdp-rdpdr-native` (0.7.0).
- **Native Host Filesystem Bridge:** Implemented `ShellumiRdpdrBackend` in `crates/shellumi-rdp/src/drive.rs` wrapping `NixRdpdrBackend` to mount local host directories (e.g. `~/Downloads` or custom user folders) as network drives into remote Windows Explorer sessions (`\\tsclient\<drive_name>` or `<drive_name> on Shellumi`).
- **Telemetry & Dynamic Directory Swapping:**
  - Real-time I/O request interception tracking exact bytes read, bytes written, and operations count.
  - Server announcement interception (`NtStatus::SUCCESS`) confirming Windows remote mount status.
  - Supports dynamic local folder swapping during active sessions via `SessionCommand::ConfigureDrive`.
- **UI & Telemetry Controls:**
  - Added `📁 Drive: <folder>` indicator and configuration button in the remote desktop session toolbar.
  - Added folder selection action `remote_desktop_choose_shared_folder` via GPUI file dialog (`cx.prompt_for_paths`).
  - Added live RDPDR telemetry metrics (`Shared Drive (RDPDR)`, `Shared Folder`, `Drive Transferred`, `Drive Operations`) in the HUD diagnostics inspector.
- **Automated Verification:** Added unit and integration test suite (`crates/shellumi-rdp/tests/drive_tests.rs`) covering drive naming, device announcements, read/write I/O request tracking, dynamic path reconfiguration, and `Rdpdr` static virtual channel creation.

### Dynamic Display Resolution Resizing over MS-RDPEDISP
- **Authentic MS-RDPEDISP Virtual Channel:** Integrated Microsoft Remote Desktop Display Update Virtual Channel Extension (`MS-RDPEDISP`) in pure Rust using `ironrdp-displaycontrol` and `ironrdp-dvc`.
- **Real-Time Client-to-Server Resolution Updates:** Dynamically re-negotiates monitor layout (`DisplayControlMonitorLayout`) on the fly when switching resolutions or resizing the viewport, without disconnecting the session, interrupting network traffic, or restarting remote applications.
- **Specification-Compliant Display Constraints:** Implemented `adjust_display_size` strictly enforcing MS-RDPEDISP § 2.2.2.2.1 constraints (width and height clamped to 200..=8192 pixels, and odd widths automatically adjusted to even values).
- **UI & Telemetry Controls:**
  - Added resolution preset switcher (`1080p`, `1440p`, `4K`, `720p`) and dynamic status badge (`⚡ 1920×1080 (Dynamic)`) in the remote desktop toolbar.
  - Added "⤢ Match Viewport" button computing window and canvas boundaries to dynamically resize the remote desktop to the exact Shellumi viewport dimensions.
  - Added live display capability rows (`Display Resizing (MS-RDPEDISP)` and `Max Desktop Area`) in the telemetry HUD diagnostics overlay.
- **Automated Verification:** Added unit and integration test suite (`crates/shellumi-rdp/tests/display_tests.rs`) covering dimension clamping, even-width enforcement, capabilities PDU negotiation, and `RequestResize` / `DisplayControlCaps` event propagation.

### Remote Desktop Sound Redirection over RDPSND (MS-RDPEA)
- **Authentic RDPSND Virtual Channel:** Integrated Microsoft Remote Desktop Audio Output Virtual Channel Extension (`MS-RDPEA`) in pure Rust using `ironrdp-rdpsnd` and `ironrdp-rdpsnd-native`.
- **Live Native Audio Playback:** Implemented `ShellumiRdpsndHandler` wrapping `cpal::RdpsndBackend` to route decoded 16-bit 44.1 kHz / 48 kHz stereo PCM audio directly to the host default output sound device (CoreAudio on macOS, ALSA on Linux, WASAPI on Windows).
- **Volume Scaling & Muting:**
  - Added real-time 16-bit PCM volume scaling (`scale_pcm_16bit`) across little-endian sample pairs without integer overflow or clipping.
  - Interactive muting directly drops audio output without interrupting the virtual channel or desynchronizing `WaveConfirmPdu` replies to the remote Windows server.
  - Bidirectional volume synchronization: reflects remote server volume adjustments (`VolumePdu`) in UI and transmits local volume commands to the driver.
- **UI & Telemetry Controls:**
  - Added `🔊 Audio / 🔇 Muted` toggle button and dedicated volume decrement/increment buttons (`🔉 -` `80%` `+ 🔊`) directly in the remote desktop toolbar.
  - Added live audio telemetry rows (`Audio Redirection`, `Audio Output`, and `Audio Data Recv`) to the HUD live protocol diagnostics inspector.
- **Automated Verification:** Added test suite (`crates/shellumi-rdp/tests/sound_tests.rs`) covering format advertisement, wave packet recording, PCM sample scaling, and muting/volume lifecycle.

### Bidirectional RDP Text Clipboard & Streaming File Transfer (CLIPRDR)
- **Authentic MS-RDPECLIP Virtual Channel:** Built `ShellumiCliprdrBackend` in `crates/shellumi-rdp/src/clipboard.rs` implementing `ironrdp_cliprdr::backend::CliprdrBackend`.
  - Negotiates `USE_LONG_FORMAT_NAMES`, `STREAM_FILECLIP_ENABLED`, `FILECLIP_NO_FILE_PATHS`, `CAN_LOCK_CLIPDATA`, and `HUGE_FILE_SUPPORT_ENABLED`.
  - Attached directly to IronRDP static virtual channel pipeline via `ConfigBuilder::with_static_channel` and `ironrdp_cliprdr::Cliprdr::new(...)`.
- **Bidirectional UTF-16LE Text Clipboard:**
  - Host-to-Remote: Copies text on host, advertises `CF_UNICODETEXT` (format 13), and supplies UTF-16LE encoded bytes with null terminator upon Windows `FormatDataRequest`.
  - Remote-to-Host: Detects remote `CF_UNICODETEXT` copies, requests data via `SendInitiatePaste`, decodes incoming UTF-16LE, writes directly into the host system clipboard via GPUI (`cx.write_to_clipboard`), and updates session state.
- **Streaming Bidirectional File Copy & Transfer:**
  - Host-to-Remote: Stages selected files on the host, constructs `FileDescriptor` list with Windows attributes and file size, advertises `FileGroupDescriptorW` (format `0xC0FE`) and `Preferred DropEffect` (`0xC0FD`), and serves chunked file data over `FileContentsRequest` (`SIZE` and `RANGE` at 64 KB per chunk) into Windows Explorer.
  - Remote-to-Host: Detects remote file copies, requests descriptor list via `SendInitiatePaste`, streams `FileContentsRequest` chunks into local target directory (`temp_dir`), and delivers `SessionEvent::ServerFilesReceived` to UI.
- **UI & Command Integration:**
  - Added `SessionCommand::SendFiles(Vec<PathBuf>)` and `SessionEvent::ServerFilesReceived` to `shellumi-remote-desktop`.
  - Added `📁 Send Files…` toolbar button and `remote_desktop_choose_and_send_files` dialog handler using native platform file picker (`cx.prompt_for_paths`).
  - Added automatic system clipboard writing for received remote text and visual status notifications for text and file transfers.
- **Automated Test Coverage:** Added unit and integration test suite (`crates/shellumi-rdp/tests/clipboard_tests.rs`) validating initialization, text round-trip, chunked range streaming, and remote download.

### Remote Desktop Security Hardening, Credential Zeroization & Fuzzing (Phase 6)
- **Credential Memory Zeroization:** Integrated `zeroize` crate across all remote desktop crates (`shellumi-remote-desktop`, `shellumi-vnc`, `shellumi-rdp`, and `shellumi-app`).
  - Implemented `Drop for SessionConfig` and `Drop for RdpClientConfig` explicitly zeroizing password buffers on destruction.
  - Redacted sensitive passwords from `Debug` representations (`password: "[REDACTED]"`).
  - Implemented `Drop for DesCipher` in `shellumi-vnc` zeroizing internal DES round keys and key bytes.
  - Zeroized ephemeral connection passwords held by `RemoteDesktopState` in `shellumi-app` when closing tabs or disconnecting.
- **RFB Decoder Fuzzing & Adversarial Robustness:** Built comprehensive adversarial fuzz test suite (`crates/shellumi-vnc/tests/fuzz_adversarial_tests.rs`) covering:
  - Decompression bomb detection: verified rejection of 500,000+ byte deflate bombs targeting 64x64 tiles with typed `RectangleError::DecompressionBombDetected`.
  - Malformed and corrupt tile types: tested invalid ZRLE subencodings, out-of-bounds packed palettes, and corrupt RLE run lengths.
  - Hextile coordinate clamping: verified subrectangles with extreme coordinates (`0xFF`, `0xFF`) are clamped to tile boundaries without panics.
  - Corrupt JPEG and zlib payloads: verified invalid JPEG headers and corrupt bitstreams are safely reported via `RectangleError::DecompressionFailed`.
  - Rectangle bounds and overflow protection: verified zero dimensions, excessive dimensions (> `MAX_RECTANGLE_DIMENSION`), and `u16` coordinate overflow edge cases.
  - Pseudorandom byte stream fuzzing: confirmed panic-free error handling across hundreds of pseudo-random byte inputs across all decoders.
- **Documentation & Compatibility:** Updated threat model (`docs/security/threat-model.md`), architecture specifications (`docs/ARCHITECTURE.md`), implementation guide (`docs/REMOTE_DESKTOP_IMPLEMENTATION.md`), and feature matrix (`docs/FEATURE_MATRIX.md`) with complete server compatibility notes and security policies.

### Remote Desktop UI Polish, Quick Connect & Workspace Persistence (Phase 5)
- **Host Editor Upgrade:** Added protocol-specific parameters for VNC (resolution presets 1080p/1440p/4K/720p, custom width/height inputs, color depth 24/32-bit, view-only mode) and RDP (Windows Domain input, resolution presets/custom, color depth, view-only mode, and Strict CA vs TOFU pinned SHA-256 certificate policy).
- **Interactive Quick Connect:** Extended Quick Connect to parse graphical targets (`vnc://[user@]host[:port]` and `rdp://[user@]host[:port]`). Prompts interactively on-canvas for credentials on demand without persisting secrets in URLs, command-line arguments, or unencrypted storage.
- **Toolbar Polish & Controls:** Added Fullscreen toggle (`window.toggle_fullscreen()`), Scaling mode switcher (`Fit`, `100%`, `Fill`), SAS key buttons (`Ctrl+Alt+Del`, `Win`, `Alt+Tab`), view-only toggle, and reconnect button.
- **Live Measured Telemetry Inspector:** Built collapsible HUD overlay displaying real-time FPS, round-trip latency, network bytes received/sent, decoded frames, rolling decode duration, geometry, and security policy directly from live protocol events.
- **Workspace Persistence:** Added `WorkspaceSessionKind::Vnc` and `WorkspaceSessionKind::Rdp` to `shellumi-core` and workspace layouts. Persists remote desktop sessions across app restarts and restores graphical desktop tabs on workspace restore.

### Embedded RDP Protocol Engine with IronRDP (Phase 4)
- Implemented `crates/shellumi-rdp`: Embedded native Microsoft Remote Desktop Protocol (RDP) client integration powered by pure-Rust `ironrdp-client` (v0.1.0) and associated subcrates (`ironrdp-pdu`, `ironrdp-connector`, `ironrdp-session`, `ironrdp-graphics`).
- Strict TLS Peer-Certificate Verification by Default: Implemented `ShellumiCertificateVerifier` enforcing `CertificateValidationPolicy::Strict` against system root trust stores, SHA-256 fingerprint computation and pinning for self-signed certificates, and TOFU (Trust-On-First-Use) verification with protection against mismatched fingerprints.
- NLA & CredSSP Authentication: Configured CredSSP and Network Level Authentication (NLA) with automatic logon and domain routing.
- Input & Scancode Translation: Implemented bidirectional mouse pointer movement and button mask translations (`PointerFlags::MOVE`, `LEFT_BUTTON`, `RIGHT_BUTTON`, `MIDDLE_BUTTON`), vertical wheel delta mapping with negative direction flags, X11 keysym to hardware scancode mapping with Unicode fallback, and SAS (`Ctrl+Alt+Del`, `Win`) FastPath PDU sequence generation.
- Decoded 32-bit RGBA Bitmaps: Converted incoming `RdpOutputEvent::Image` buffers into 32-bit RGBA `Framebuffer` updates with dirty rectangle damage tracking and frame ready notifications.
- Integrated RDP background session task into `shellumi-app` actions and wired toolbar SAS button.

### Native Remote Desktop Engine & VNC Advanced Decoders (Phase 0, 1, 2, 3)
- Implemented `crates/shellumi-remote-desktop`: 32-bit RGBA `Framebuffer` with row-major memory, dirty rectangle tracking, `MAX_FRAMEBUFFER_DIMENSION = 8192` bounds enforcement, bounded async channels (`SessionCommand` and `SessionEvent`), and true FPS/latency/byte counters.
- Built native GPUI canvas rendering component (`remote_desktop_canvas.rs`) converting thread-safe `FramebufferSnapshot` into `gpui::RenderImage` with aspect-ratio preserving `Fit`, `Original` (100%), and `Fill` (stretch) scaling modes.
- Implemented `crates/shellumi-vnc`: Native pure-Rust RFB client protocol engine supporting RFB 3.3, 3.7, and 3.8 version negotiation, standard FIPS 46-3 DES challenge-response VncAuth (RFC 6143 Section 7.2.2), and ServerInit screen geometry parsing.
- Added advanced rectangle decoders in `crates/shellumi-vnc/src/decoder/`:
  - `Hextile` (Encoding 5): 16x16 tile decoder handling Raw tiles, BackgroundSpecified, ForegroundSpecified, AnySubrects, and SubrectsColoured with bounds clamping.
  - `ZRLE` (Encoding 16): Persistent zlib decompressor across RFB updates, 64x64 tiles, Raw, Solid, Packed Palette (1/2/4 bpp), Plain RLE, Palette RLE, and strict decompression bomb limits.
  - `Tight` (Encoding 7): Pure-Rust JPEG decompression using `image` (no external `turbojpeg` binaries), Fill compression, and Basic zlib compression with 4 persistent streams, palette filter, and gradient prediction.
  - `Raw` (Encoding 0), `CopyRect` (Encoding 1), and `DesktopSize` (Encoding -223).
- Implemented bidirectional clipboard text synchronization (`ServerCutText` and `ClientCutText`) with `MAX_CLIPBOARD_BYTES` safety limits and loop suppression to eliminate echo loops.
- Replaced mock Ubuntu/Windows drawings and hardcoded 60 FPS/14 ms metrics with truthful protocol state indicators and real measured telemetry.

### Dual-Pane Graphical SFTP File Manager
- Implemented full 4-scenario SFTP file management: Local-to-Local, Local-to-Remote, Remote-to-Local, and Remote-to-Remote.
- Native macOS folder MIME icons (`Documents`, `Downloads`, `Desktop`, `Movies`, `Music`, `Pictures`, `Applications`, `Public`, and generic `folder`) integrated into both table file rows and macOS breadcrumb path bar.
- Interactive macOS breadcrumb path bar with history back/forward navigation (`<` and `>`), detailed columns (Name, Permissions, Date Modified, Size, Kind), and natural parent navigation (`..`).
- Recursive file and folder transfer engines (`sftp_local_copy_recursive`, `sftp_upload_recursive`, `sftp_download_recursive`) supporting arbitrary directory hierarchies without OS errors.
- Dedicated per-pane status bar (`h(px(26.0))`) displaying real-time selection counts and instant "Deselect" action.
- Empty space click-to-deselect with event stop propagation on row clicks to prevent selection conflicts.
- Isolated context menu overlay with transparent click-outside backdrop (`inset_0()`) and hover isolation preventing underlying row highlighting.

### Uniform Action Bar & Navigation Architecture
- Fixed top padding inconsistencies across all pages (`Hosts`, `Keychain`, `Port Forwarding`, `Snippets`, `Known Hosts`, `Session Logs`, `Settings`, and `Workspaces`).
- Every page now features a pinned 56px action bar flush with the window top divider (`border_b_1().border_color(rgb(MacTheme::BORDER))`) and uniform scrollable content area (`p_6()`).
- Eliminates vertical jitter and alignment jumps when navigating between sidebar items.

### Command Palette & Navigation Iconography Overhaul
- Upgraded Command Palette (`Cmd+K`) icons with high-resolution vector assets (`edit`, `invite member`, `Hosts`, `Infrastructure`, `Diagnostics`, `Terminal`, `Mobile`).
- Upgraded filtering, sorting, grid/list view mode icons and popover menus.
- Connected group settings inspector and reusable identity settings modal dialogs.
- Fixed identity selection precedence so host destination usernames (e.g. `root`) take precedence over local user defaults when selecting an existing SSH key.

## 0.0.6-alpha

### Modern Desktop Navigation & Group Details Inspector
- Added slide-over Group Details Inspector panel with parent group hierarchies, cloud sync toggles, and protocol defaults.
- Group card context menu with Quick Connect, Connect, Edit Group Details, Collaborate, Move To, Copy To, and Remove actions.
- Reusable Identity settings modal dialog for managing keys, passphrases, and usernames.
- Team member invite modal dialog supporting multi-recipient team collaboration invitations.
- Multi-protocol support foundations (Telnet, Serial, Mosh, Local, SFTP, Remote Desktop VNC/RDP).

## 0.0.4-alpha

### macOS Dark Gallery UI Overhaul
- Updated the entire desktop GUI design across all screens, modals, cards, badges, and controls to match the native macOS Dark theme and tokens from `gpui_macos_dark_gallery`.
- Replaced host list item chrome with rounded 30x30 navy glyph badges (`⌘`), secondary caption typography, and interactive hover states.
- Restructured host editor modal into a two-column layout with left category navigation rail (`General`, `Connection`, `Authentication`, `Proxy`, `Advanced`), local vault security card, and right-aligned actions.
- Styled terminal canvas with deep black contrast background (`0x0c0f13`), 1px subtle split divider borders (`0x46464a`), and protocol-specific tab glyphs (`⌘`, `⚡`, `⚠`, `🔌`, `📁`).
- Redesigned cards across Port Forwarding (status dots & `⇄` badge), Keychain (`⚿` blue badge), Snippets (line-numbered code block with comment highlights), Workspaces (deep blue badges), and Overview metrics.

### Keyboard Shortcuts Implementation & Action Architecture
- Created comprehensive keyboard shortcuts reference in `docs/SHORTCUTS.md` covering application, tab, pane, terminal, and navigation shortcuts across macOS, Linux, and Windows.
- Declared 37 discrete GPUI action structs with corresponding platform keybindings (`cmd-...` on macOS, `ctrl-...` on Linux/Windows).
- Mounted top-level focus tracking (`.track_focus(&self.focus)`) and centralized `.on_action(...)` handlers on `shellumi-root` to ensure shortcuts function consistently across all desktop pages, tabs, and modals.
- Implemented dual-layer keyboard shortcut interceptor (`handle_app_shortcut`) in `terminal_input` to prevent active PTY streams from swallowing application hotkeys.
- Added sidebar visibility toggle (`Cmd+\` / `Ctrl+\`) across all workspace view modes.
- Added automated test suite `verifies_keyboard_shortcut_actions_and_keystroke_parsing`.

## 0.0.3-alpha

### macOS HIG Dark Theme & Visual Design Overhaul
- Centralized macOS Human Interface Guidelines (HIG) dark mode tokens in `shellumi-app::theme` (`MacTheme`).
- Harmonized all application UI surfaces: window canvas (`0x1c1c1e`), workspace content (`0x18181a`), sidebar (`0x252528`), surfaces/toolbars (`0x2c2c2e`), borders (`0x46464a`), and inputs (`0x303034`).
- Updated command palette (`Cmd+K`), tab bar chrome, terminal active canvas, and split-pane dividers.
- Harmonized all overlay modals: dual-pane SFTP transfer drawer, port forwarding manager, session replay player, shell integration inspector, mobile simulator, multi-host batch runner, team vaults, and system diagnostics.
- Refactored button interaction hierarchy to eliminate duplicate GPUI hover style registrations.

### Brand & Multi-Platform HIG App Icons
- Redesigned and replaced application logo and platform icons following Apple macOS Human Interface Guidelines (squircle geometry with continuous curvature, subtle lighting, border, drop shadow).
- Generated complete platform icon assets: macOS `.icns`, Windows `.ico`, Linux PNG icon themes (`16x16` up to `1024x1024`), Favicon, and Web Touch icons.
- Updated documentation and README assets.

### System Keychain Daemons & Benchmark SLA Hardening
- Integrated native OS credential daemons status detection for macOS `securityd`, Linux Secret Service (`secret-tool`), and Windows Credential Manager (`PasswordVault`).
- Calibrated PBKDF2-HMAC-SHA256 benchmark SLA criteria to accommodate unoptimized crypto iterations during debug test runs (`cfg!(debug_assertions)`).
- Enforced strict `.gitignore` patterns for local GUI screenshot galleries and attachment caches.

## 0.0.2-alpha

### Post-tag packaging repair

- Verified and published the unchanged `v0.0.2-alpha` tag using the repaired
  workflow: all four native build/package jobs passed, with 15 assets and
  validated checksums/source provenance.

- Repair Debian prerelease version conversion, validate package inputs before
  output cleanup, require both binaries, and generate root-owned Debian archives.
- Add three actual-helper packaging regression tests (321 workspace tests on main).
- Support manual release retries from unchanged source tags with corrected
  packaging tools and explicit source/helper provenance.

### Application changes

- Interrupt blocked SSH pipe reads/writes on cancellation and enforce one bounded
  deadline per complete packet (30 seconds by default), including SFTP handshake.
- Terminate the SSH child after pipe failure/interruption; keep cleanup warnings
  with remote staging paths when a connection cannot be reused safely.
- Add blocked/trickled-pipe and nonresponsive SSH connection acceptance tests.
- Align crate, FFI/diagnostic and package versions; require release tags to match crate versions.
- Patch the existing xattr 0.2.3 Linux errno compatibility failure while retaining
  upstream licenses and native behavior; native Linux app build remains for CI.


- Reject unsafe listing filenames before joining GUI transfer destinations.
- Align live SFTP reads with the codec’s 16 MiB frame limit before allocation.
- Stage SFTP downloads/uploads privately and publish only after validated transfer
  completion; preserve existing destinations on pre-publication failure/cancel.
- Add graphical queued/running Cancel actions, live byte progress, real worker
  limits and stable tab/listing updates. Cancellation interrupts SSH pipe waits; failed
  remote cleanup retains a visible temporary-file path.
- Prevent byte progress and CLI queue previews from claiming completed transfers.
- Extend OpenSSH acceptance with destination preservation and cancellation in
  both directions; cover EOF/close failures, symlink safety and commit races.

- Add self-contained macOS OpenSSH/SFTP acceptance covering saved group identity
  resolution, encrypted-key askpass, listing, binary/empty transfers, reconnect,
  wrong-passphrase and changed/unknown server-key rejection.
- Require a matching successful final SFTP CLOSE response before reporting upload,
  download or directory-listing success; propagate close errors and disconnects.
- Add optional explicit OpenSSH client configuration for isolated SFTP acceptance.

- Add host/group GUI identity selection with preserved bindings and refresh.
- Apply saved identities to SSH, graphical/terminal SFTP, workspace restores and
  tunnels using a shared background resolver and validated launch policy.
- Support password/key-passphrase references through a separate OpenSSH askpass
  helper; require existing host trust, reject MFA/trust prompts, and keep secrets
  out of command arguments. Key/certificate paths support spaces and quotes.

- Reconcile progress documents with the actual SFTP, identity, keychain and Drive
  integration status; record missing live acceptance.
- Remove shared credential-fallback and Drive vault encryption passphrases;
  require explicit keys and standard Drive KDF settings.
- Disable SFTP agent forwarding and require previously trusted host keys.
- Pipe HTTP headers and UTF-8 bodies to curl through stdin rather than argv;
  reject malformed header input and ignore user curl configuration.
- Regression coverage: 318 workspace tests passed on macOS, three opt-in tests ignored;
  both self-contained SSH/SFTP acceptance tests passed separately. Native xattr
  verification passed 4 integration tests and 1 doc test.

## 0.0.1-alpha

First alpha milestone for Shellumi's local-first Rust/GPUI desktop.

### Added and connected

- Automatic platform data paths and database initialization.
- Navy/teal desktop navigation, host inventory and inspector, and host editing.
- Functional snippet/workspace editors, saved settings, host import/export and
  group defaults connected to local storage.
- Real SSH/local PTY sessions, measured terminal sizing, scrolling and split panes.
- Public SSH-key and trust-store tools, real tunnel sessions and local file browsing.
- Masked encrypted-backup export/restore with transactional error rollback.
- README app screenshots, current feature status and engineering roadmap.

### Corrected

- Preserve terminal text attributes across separate input chunks.
- Stop automatic dispatch of startup commands before authentication readiness is known.
- Remove simulated remote SFTP listings, transfer completion and tunnel traffic.
- Report unfinished cloud synchronization and network collaboration explicitly.
- Update release packaging for prerelease versions and exclude staging directories
  from uploaded assets and checksum generation.

### Verification and limits

The implementation passed 270 workspace tests, with one additional opt-in SSH
server test exercised separately. Formatting, Clippy and a local Intel macOS
release build passed. GUI checks covered local editing, shell launch, preferences,
long output, scrolling and split sizing.

This alpha is unsigned, not production-ready and not validated on every target
platform. Graphical remote SFTP, Drive transport, authenticated cloud discovery
and network collaboration remain unfinished. See `docs/GUI_STATUS.md`.
