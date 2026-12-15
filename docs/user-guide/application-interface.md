# <img src="../../resources/icon_pack/icons/48/regular/shellumi_logo.png" width="24" height="24" alt="Shellumi"> Application Interface

[Docs Home](../README.md) / [User Guide](README.md) / Application Interface

---

Shellumi is a native GPUI (`0.2.2`) desktop application organized into four coordinated surfaces:

1. **Top Bar & Window Chrome:** Displays the active **Vault Badge** (and remote server chip for Shellumi Server vaults), sync status indicator, quick-open new vault window (`🗗` / `Cmd+Shift+N`), and platform window controls (transparent titlebar with traffic lights on macOS; integrated workspace controls on Windows/Linux with native decorations available as a fallback). Quick Connect is beside the view options in the Hosts toolbar. It opens below its icon in narrow windows.
2. **Left Navigation Rail (`nav_items`):**
   - Primary rail items (`main.rs:2244-2251`): **Hosts**, **Keychain**, **Port Forwarding**, **Snippets**, **Known Hosts**, **Session Logs**, plus **Settings** at the rail footer.
   - Additional registered workspace/tool routes (`app_render.rs`): **Overview**, **Workspaces**, **SFTP Files**, **Vaults**, **Integrations**.
3. **Primary Content Canvas:** Renders the active inventory list/grid, terminal tabs & split panes, dual-pane SFTP manager, or Remote Desktop canvas.
4. **Unified Right-Hand Inspector (`InspectorCoordinator`):** At most **one** Inspector is active per window. Selecting any object replaces the Inspector smoothly:
   - **Side Mode:** Shown alongside content when remaining primary content width is `>= 560` logical px.
   - **Focused Content Mode:** Expands into the center content area on narrower windows (`< 560` logical px) with an accessible Back/Close control.

---

## Window controls

On Windows, the same custom titlebar button maximizes the workspace and
restores its previous size and position. The Shellumi logo uses normal
toolbar padding on Windows and Linux; only macOS reserves space for its
traffic lights while they are visible.

## Inventory toolbars

In Hosts, Keychain, Port Forwarding, Snippets, Workspaces, Known Hosts and Session Logs, use the left side for creation or the primary library action. View, filter, sort and other secondary controls are compact on the right. Keychain, Known Hosts, and Session Logs keep the filter directly to the left of List/Grid. Hover over an icon to see its action; the List/Grid toggle also tells you which view is active. Session Logs opens directly to the recordings library; playback has a Back control above the replay instead of a footer. SFTP and Active Transfers keep their own controls.

## Navigation, Draft Guards & Dialogs

- **Unsaved-Draft Guard:** Navigating to another host, switching tabs/pages, changing vaults, or closing a window with unsaved Inspector edits triggers a **Save / Discard / Keep Editing** confirmation dialog (`INS-008`..`010`).
- **Multi-Window Vault Binding:** Each window binds independently to its own `VaultId`; closing one window closes only that window without terminating unrelated windows or sessions.
- **Command Palette:** Open with `Cmd+K` on macOS, or `Ctrl+K` on Windows/Linux (`Ctrl+Shift+K` when a terminal has focus). Press Escape to close it and return focus to where you were. The palette shows commands you can use from the current view: for example, **Toggle Broadcast Input** mirrors typing across terminal panes and only appears with an active split terminal. You can still search for and open saved hosts or workspaces from inventory views. See [Keyboard Shortcuts](../reference/keyboard-shortcuts.md).

## Accessibility & Platform Notes

- Keyboard navigation, focus indicators, high-contrast themes, and Escape/Enter Inspector controls are supported (`INS-020`).
- **Limitation:** GPUI `0.2.2` has limited native OS screen-reader tree exposure ([Accessibility](../design/accessibility.md)). Windows and Linux native window chrome and interactive DPI/menu behavior remain `NOT TESTED` (`PLAT-001`, `PLAT-002`).


### Sidebar and title bar

Use the sidebar icon before the Shellumi logo to switch between full navigation and the compact icon rail. The sidebar stays visible in both modes, and Shellumi remembers your choice on this device. The keyboard shortcut does the same. Active sessions and SFTP still use the full window.

Double-click the branding or unused title-bar space to maximize or restore on Windows and client-decorated Linux. On macOS the system’s title-bar double-click preference applies. Buttons, tabs, and the vault picker are not drag handles.

On Hosts, search matches both host records and group names or paths. A search
within a group stays in that subtree. Tag filters hide groups without tagged
hosts, and filtered results list hosts before groups.
