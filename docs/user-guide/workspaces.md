# <img src="../../resources/icon_pack/icons/48/regular/workspaces.png" width="24" height="24" alt="Workspaces"> Workspaces & Layouts

[Docs Home](../README.md) / [User Guide](README.md) / Workspaces

---

Workspaces save multi-session arrangements—associated hosts, preset or nested split layouts, tab names, descriptions, and tags—so you can reopen an entire operational environment in one action inside the active vault.

## Prerequisites & Access

- An unlocked local or remote vault.
- Open **Workspaces** from the navigation rail, or search the Command Palette for a saved workspace by name.
- Use the view icon beside **New workspace** to switch between Grid and List. Shellumi remembers your choice on this device.
- Click **New workspace** to create a layout in the Inspector, or use **Open**, **Edit**, or **Delete** on a saved workspace.

---

In **New workspace**, use **Add terminal pane…** under **Terminal sessions**.
The search field and matching hosts stay below that control. Type to narrow
the list, choose a host or **Local shell**, and repeat for each pane.

## Step-by-Step: Creating & Opening a Workspace

1. Open **Workspaces** and click **New Workspace**.
2. Enter **Name** (e.g., `incident-triage`), a **Layout Preset** (vertical, horizontal, or grid) and optional **Description**.
3. Add two to eight terminal panes, configure broadcast exclusions, and click **Save**. Two panes can use the same host. For one pane, connect from **Hosts** or open a local terminal. Older one-pane workspaces are hidden in the desktop inventory and Command Palette. Their vault records are preserved; connect to the host from **Hosts** instead. Existing tags are preserved on edit.
4. Click **Open** on the workspace to launch it. Use **Edit** to change the saved layout or **Delete** to remove it after confirmation.

### Saved Layout vs. Live Remote Processes

- Reopening a workspace **launches fresh SSH/terminal sessions** for the saved host definitions and layout.
- Closing the active workspace tab returns to the page you opened it from. Other session tabs opened from a view return to that view too; tabs opened while a session is visible keep the normal adjacent-tab behavior. If you have already switched to a different page, closing a background workspace does not navigate away.
- Saved SSH panes use the same host-key checks and legacy SSH setting as a standalone host connection. If legacy compatibility is off and the server offers a supported older algorithm, Shellumi can ask to try it once for that pane. Any host-key approval is separate. Canceling or failing a saved-host check leaves the workspace unopened. A destination-only SSH pane also honors the legacy setting, but OpenSSH handles its trust prompts in that pane.
- Shellumi loads workspace settings from the vault once, then checks saved SSH hosts in parallel before opening the panes. If approval is needed, prompts still appear in pane order.
- Shellumi does **not** restore live remote OS processes (such as an already-running `htop` or `vim` process on a remote server) across application restarts (`REQ-TERM-006`).

---

## Broadcast Input & Split Panes

- Inside an active multi-pane session, toggle **Broadcast Input** explicitly to mirror keystrokes across selected panes.
- Excluded panes are visually distinct, and broadcast mode can be disabled immediately from the toolbar.

---

## Vault Isolation, Errors & CLI

- **Vault Isolation:** Workspaces are strictly scoped to their owning vault (`SavedWorkspace`). Hosts from another vault cannot be mixed silently.
- **Missing or Failed Hosts:** Missing saved host references or identity resolution errors can stop workspace launch before starting any sessions. Partial-failure recovery remains a planned improvement.
- **CLI Management:**
  ```bash
  shellumi-cli ~/vault.db workspace add incident-triage --layout grid --tags ops,prod
  shellumi-cli ~/vault.db workspace list
  shellumi-cli ~/vault.db workspace show <id>
  shellumi-cli ~/vault.db workspace duplicate <id> incident-triage-eu
  shellumi-cli ~/vault.db workspace delete <id>
  ```

## Related Documentation

- [Terminal](terminal.md) · [Vaults](vaults.md) · [Keyboard Shortcuts](../reference/keyboard-shortcuts.md)

### Save a live terminal layout by name

Split an active terminal vertically or horizontally, select another saved terminal connection or local shell in the split picker, and choose **Save workspace** in the terminal toolbar (or Command Palette). For example, split horizontally, select the bottom pane, and split it vertically: the saved workspace opens with one pane above two side-by-side panes. **Workspaces → Grid** shows the actual arrangement and pane names in a compact diagram; **List** shows the layout type and pane count. A workspace inspector opens with the captured panes, layout and broadcast exclusions. Enter a name, optionally add a description, and save without leaving the terminal tab. Drag a divider between panes to make one side wider or taller. Each divider resizes its own pair of panes or pane groups, so you can adjust a nested split without shifting the rest of the workspace. The terminal sessions stay connected. **Save workspace** captures the resized layout as a new workspace; dragging does not overwrite the saved workspace you opened. Nested layouts retain their split directions and ratios using versioned pane-index trees. Unchanged grids retain their preset; resizing a grid captures it as a custom layout. In a grid with an odd pane count, the last pane spans its row. The live capture form asks for a name and optional description only, with a read-only summary of the captured layout and membership. To change the arrangement, cancel and adjust the live terminal panes before capturing again. The separate workspace library editor retains layout presets. New captures support saved SSH, Mosh, Telnet and Serial hosts plus local shells; unsaved quick connections must first be saved as hosts. Restore requires the relevant local protocol tools. No terminal output, credentials or running remote processes are stored by this capture. Older clients do not understand custom tree layouts; cross-version sync/restore remains unverified. Native acceptance pending.

The responsive terminal toolbar uses shared icon controls with tooltips; narrower windows use icon-only controls. Keychain and Known Hosts now have independent list/grid and alphabetical sorting state, with a direct inventory text filter and a separate refresh action.
