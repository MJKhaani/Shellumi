# <img src="../../resources/icon_pack/icons/48/regular/hosts.png" width="24" height="24" alt="Hosts"> Hosts & Groups

[Docs Home](../README.md) / [User Guide](README.md) / Hosts & Groups

---

Shellumi organizes every remote endpoint—SSH, Mosh, Telnet, Serial, RDP, and VNC—into vault-scoped host profiles and named groups managed through the **Unified Right-Hand Inspector**.

When the Hosts grid or list is longer than the viewport, use the scrollbar on the right to jump or drag to a position. Mouse wheel and trackpad scrolling still work.

**Leaving an editor:** Back and Cancel leave an untouched draft without a
prompt, including an editor with default values. Moving focus, selecting text,
or revealing a credential does not change the draft. If you edited a value,
choose **Keep Editing** to return to your draft or discard it to continue to
the page or item you selected.

**Quick Connect** is immediately before the view options in the Hosts toolbar. On a narrow window, select the **Quick Connect** icon to open the field below it. Type a destination and press **Enter** or click the **Connect** icon. Partial text still filters saved hosts. Use the [Quick Connect shortcut](../reference/keyboard-shortcuts.md) or Command Palette to jump to the field from another view.

## Prerequisites & Access

- An unlocked local or remote vault.
- Open **Hosts** from the left navigation rail (or press the Hosts shortcut in [Keyboard Shortcuts](../reference/keyboard-shortcuts.md)).
- Click **New Host** or **New Group** to open the right-hand Inspector, or select any host or group to view and edit it. The bottom bar holds the record’s actions. The trash icon at the bottom left asks for confirmation before deleting; Save and Cancel stay on the right.

---

To invite someone to a server-backed team vault, use **Team and profile options → Invite team members** in the Hosts toolbar.

## Supported Protocols & Default Ports

| Protocol | Default Port | Key Configuration Fields |
| --- | --- | --- |
| **SSH** | `22` | Hostname/IPv4/IPv6, Port, Username, Auth (`Existing Identity`, `Enter Credentials`, `Ask on Connect`), Jump Host, Startup Snippet |
| **Mosh** | `22` (SSH bootstrap) + UDP `60000–61000` | Hostname/IP, SSH Port, Username, Prediction Mode (`adaptive`, `always`, `never`, `experimental`) |
| **Telnet** | `23` | Hostname/IP, Port (displays prominent **cleartext / unencrypted** warning) |
| **Serial** | N/A | Serial Device Path (e.g. `/dev/ttyUSB0`, `COM3`), Baud Rate (`9600`, `115200`, etc.) — hides network & remote credential tabs |
| **RDP** | `3389` | Hostname/IP, Port, Username, Domain (optional), Resolution, Color Depth, View-Only, Strict TLS, Audio (`RDPSND`), Microphone (`MS-RDPEAI`), Shared Drives (`RDPDR`) |
| **VNC** | `5900` | Hostname/IP, Port, Optional Username, Password / No-Auth, Resolution, Color Depth, View-Only |

> **Address Formats:** Shellumi validates DNS hostnames, IPv4 addresses (`203.0.113.10`), and IPv6 addresses (`2001:db8::10` or `[2001:db8::10]`), rejecting whitespace, control characters, and shell metacharacters.

---

## Step-by-Step: Creating a Host

1. Click **New Host** in the **Hosts** view.
2. Enter a **Label** (display name, e.g. `prod-api-01`) and choose the **Protocol**.
3. Enter **Hostname / IP** and verify or customize **Port**.
4. Choose **Group** above **Username**. Focusing the field offers up to five groups ranked by the number of hosts in each group and its subgroups. Type to filter by visible name or path (for example, `Office › Switches`). Exact matches appear before larger partial matches. If several groups share a name, choose the one with the right path; a genuinely new name creates a root group when you save. Use Up/Down and Enter to choose an option. The matching groups appear directly below the field. **Tags** and **Host logo** are separate fields.
5. Under **Sign in with**, choose how Shellumi should sign in:
   - **Use group sign-in:** New hosts default to this when a compatible group identity is available. For SSH/Mosh or RDP, leave **Username** blank to use that identity’s username. Explicit authentication choices are preserved.
   - **Use a saved identity:** Select a protocol-compatible reusable identity from the current vault.
   - **Enter credentials:** SSH, Mosh, RDP, VNC, and WinRM can save a host-specific password in the selected encrypted personal vault. Standard Drive sync includes it when enabled for that vault. Shared Server credentials use the separate shared inventory editor.
   - **Save as reusable identity:** Save or reuse an identity in the active vault. Its login password is encrypted in that vault. Linked SSH key files and their passphrases are separate from host login passwords.
   - **Ask when connecting:** Prompt at connection time without storing secrets.
6. Click **Save** in the Inspector footer.

To update a saved RDP or VNC host, select its card, then choose **Edit** beside **Connect Desktop** in the Inspector footer. The connection details, sign-in account, and display options are shown in the scrollable details area above.

### Fictional Protocol Examples

- **SSH:** Label `edge-gw`, Protocol `SSH`, Host `203.0.113.42`, Port `2222`, Username `ops`, Jump Host `bastion-eu`.
- **RDP:** Label `win-admin-01`, Protocol `RDP`, Host `198.51.100.25`, Port `3389`, Username `Administrator`, Domain `CORP`, Strict TLS enabled.
- **VNC:** Label `mac-build-02`, Protocol `VNC`, Host `192.0.2.88`, Port `5900`, Security `Auto-Negotiate` / `VncAuth`.
- **Mosh:** Label `roam-dev`, Protocol `Mosh`, Host `dev.example.invalid`, SSH Port `22`, Predict `adaptive`.
- **Serial:** Label `switch-console`, Protocol `Serial`. Open **Detected serial devices** and choose the matching local adapter, or enter its path manually (for example `/dev/cu.usbserial-0001` on macOS, `/dev/ttyUSB0` on Linux, or `COM3` on Windows). Use **Refresh devices** after plugging in an adapter. **Console: 9600 8N1** sets 9600 baud, 8 data bits, no parity, one stop bit, and no flow control without changing the device. Match your device’s manual if it uses different settings. The picker never opens an adapter automatically; confirm its local name before connecting after restoring a profile on a different computer.

---

## Groups, Inheritance, Tags & Organization

- **Creating & Selecting Groups:** Click **New group** in the Hosts toolbar. Select a saved identity or use **Create SSH identity** or **Create Windows identity** to enter a new one without leaving the Inspector. **Create and select** stores the reusable identity immediately. Click **Save** on the group to apply it. An identity created this way remains available in the active vault’s Keychain view even if you discard the group draft. Empty groups do not require a placeholder host. Click a group card to open its Inspector. Use **Open group** in the Inspector to show its own hosts and hosts in every nested subgroup. Use the Inspector for editing, removal, connection and collaboration actions. Existing tags are preserved on editing; the group editor supports choosing a parent and separate protocol identities.
- **Configuration Inheritance:** The nearest compatible group identity supplies inherited credentials, unless the host has an explicit identity, its own credentials, or an explicit Ask on Connect choice. See [vault compatibility below](#nested-groups-and-group-identities-schema-34).
- **Tags, Search & Sorting:** Filter hosts by group, tag, or search query in the Hosts toolbar.
- **Moving Hosts:** Reassign a host’s **Group** in the Inspector. Moving or copying hosts across *different* vaults requires an explicit cross-vault action so credentials never leak silently.

---

## Importing & Exporting Configurations

Use `shellumi-cli` (or the Hosts import/export actions) to migrate inventories:

```bash
# Import OpenSSH config or CSV into a vault database
shellumi-cli ~/vault.db import-ssh-config ~/.ssh/config
shellumi-cli ~/vault.db import-csv hosts.csv

# Export non-secret host definitions
shellumi-cli ~/vault.db export-ssh-config
shellumi-cli ~/vault.db export-csv
```

> **Security Note:** Plaintext private keys and passwords are never exported by `export-ssh-config` or `export-csv`. Encrypted full-vault export uses `vault export` (see [Known Issues](../project/known-issues.md#sync-004--full-vault-exportimport-does-not-consistently-preserve-stable-object-associations)).

---

## Unsaved-Change Protection & Troubleshooting

- **Dirty Edit Guard:** If you modify fields in the Inspector and click another host, switch tabs, switch vaults, or close the window, Shellumi presents a **Save / Discard / Keep Editing** guard so edits are never silently lost.
- **Common Errors:**
  - *Invalid Port / Hostname:* Ports must be `1–65535`; hostnames cannot contain spaces or shell metacharacters.
  - *Incompatible Identity:* Selecting an identity whose auth type is unsupported by the chosen protocol (e.g., SSH key on RDP) is blocked by `ProtocolCapabilities`.
  - *Unresolved Sync Dependency (`SYNC-003`):* If a synced host's identity is missing locally, authentication fails closed until you assign a valid credential.

## Related Documentation

- [Identities & Keychain](identities-and-keychain.md) · [Terminal](terminal.md) · [Remote Desktop](remote-desktop.md) · [CLI Reference](../reference/cli.md)

### Host editor layout

Select the protocol and fill the essential connection fields. Group comes before **Sign in with**. Saved identities can be searched by name or username. The group and saved-identity modes show the default username and an optional override. Saving an unrelated field keeps existing secrets; **Replace** and **Remove** are explicit choices. Expand Serial Settings, Proxy / Jump Host or Advanced Settings as needed. Collapsing a section does not remove its settings. Use **Copy full error** if a save fails, then review the corresponding fields before retrying.

## Nested groups and group identities (Schema 34)

Select a group to open its inspector. The Inspector displays the parent, the number of direct subgroups, the total host count including nested groups, and separate Linux/SSH and Windows/RDP identities. It offers up to five host shortcuts ranked by how often you opened them in the current window, with more recent opens breaking ties. These shortcuts start empty, stay in memory, and do not sync. Click a shortcut name to inspect it, or its connection icon to connect. Use **New child group** or select a parent in the group editor, and use **Open group** to browse the group’s direct child groups and all hosts in its subtree. Host counts on group cards and rows include nested hosts; search and tag filters still apply to the host list. The footer keeps **Edit** and **Open group** together, with the remove button on the left. Invite members from the Hosts toolbar’s team and profile menu. Group names remain unique per vault; rename updates child and host associations transactionally. Move or delete children before deleting a parent. With **Use group sign-in**, Shellumi checks the host’s group, then each parent up to the root. The first compatible identity wins; if none is found, Shellumi asks for credentials. An inherited vault password uses its identity’s username, not a username previously saved on the host. SSH and Windows identities are never substituted for each other. Existing identities are preserved in the SSH/Linux slot; existing RDP groups require explicit Windows identity selection. VNC uses explicit compatible credentials rather than either group slot.

**Vault compatibility:** In personal vaults, Google Drive carries nested groups and Windows identity links in the same encrypted snapshot as the rest of the supported inventory. The experimental shared Server editor has separate nested-group and Windows Password identity support; legacy Server vaults are not automatically converted. Remove or replace a group’s selected identity before deleting it. Live two-device acceptance remains pending.

### Local OpenSSH key discovery

Open **Keychain → Review new SSH keys** to see unlinked OpenSSH-format key files from your OS user's `.ssh` folder. Shellumi reads the public fingerprint without unlocking the private key or needing a matching `.pub` file. **Use on this device** creates an identity in the current vault pointing to the existing file. **Ignore** remembers that fingerprint on this device, including if the file is renamed. Shellumi no longer creates identities automatically, and existing identities are unchanged. Neither choice copies or synchronizes the private key. Use **New Identity** to point to a key elsewhere or use an SSH agent. PEM-only and PuTTY files do not appear in automatic review. For cross-device use, explicitly choose Vault storage in the encrypted Default Personal vault.

Click the body of a group card to inspect it. Use its **Open group** icon button to browse all hosts in the group and its subgroups without opening an inspector. Only direct child groups are shown as navigation entries. The Hosts path bar shows `All hosts › Parent › Subgroup` as interlocking segments in the current app theme. The current group is highlighted; hovering and pressing change the color, not the shape. Click **All hosts** or any ancestor to jump back; unsaved inspector edits still require a decision. If a subgroup's stored name starts with its parent's name followed by ` / `, the Hosts cards, rows, and breadcrumb show only the child label. This does not rename the group or change membership. A small stacked-folder icon beside a group name in either grid or list view indicates that it contains subgroups. Hover over the icon for an explanation; the icon is absent on groups without subgroups. Host totals are still shown. Click a host card or list row to inspect it, or use its **Connect to host** icon button to connect directly through the normal protocol-specific authentication pipeline. Double-click is not required. Unsaved inspector edits remain protected; resolve a dirty draft and retry a connection if necessary. The inspector's View group hosts action follows the same group navigation path.

## Host logos

In the Host Inspector, use **Host logo (optional)** to choose artwork from the bundled icon pack. A chosen logo (including Generic server) always wins, even when automatic detection is off. Select **Automatic / protocol icon** to clear the override. If enabled in **Settings → Monitoring**, Shellumi detects supported operating systems when you open an eligible saved SSH terminal. The result appears in the Hosts grid and list; unknown hosts use the protocol icon. Windows, mobile OS, and other bundled logos can be selected manually without contacting the host.

The fenced Server draft can show **Verified shared remote desktops** in **Settings → Synchronization** after a successful fetch of the selected, unlocked vault. This view is read-only and shows supported RDP/VNC profile names and their group paths. Ordinary local and legacy Server host views are unchanged.

In the shared RDP draft, the preview offers **Connect RDP** on a verified RDP profile. The RDP server needs NLA and a certificate trusted by the local computer, matching the host name in the profile. Refresh and reselect the host if the vault changed. VNC remains preview-only; authorized members can use the separate shared editor in Synchronization.

### Back up host credentials to Google Drive

In the default personal vault, open **Settings → Synchronization**, connect Google Drive, and choose **Create credential backup**. Enter a backup password and save it with the returned backup code. This is an explicit encrypted backup, separate from ordinary Drive sync. It does not enable sync or replace your normal backup. The backup contains supported host metadata, nested groups, snippets and saved SSH/RDP/VNC passwords and Password identities, but it does not copy external SSH key files or certificates. The app refuses unsupported or inaccessible credentials rather than silently leaving them out.

On a fresh installation, sign into the same Google account, choose **Restore credential backup**, and enter the code and backup password. Shellumi will not overwrite an existing vault. Restored login passwords go into encrypted records in the restored vault, not into the OS credential store. This separate recovery flow does not enable ordinary Drive sync.


## WinRM PowerShell (experimental)

In the Windows desktop app, choose **Hosts → New host → Protocol → WinRM**.
Select **HTTPS** (default port **5986**) or **HTTP** (default port **5985**) to
match the server’s listener and enter the host and Windows account. The server
must expose `/wsman` and authorize that account for PowerShell remoting.
**Ask when connecting** prompts each time; **Enter credentials** can save the
password in the selected encrypted personal vault. Shellumi does not reuse an
SSH or RDP identity.

HTTPS is the default and recommended option. For a known HTTPS server you
independently trust, edit the host, enable **Allow skipping TLS verification**,
and save. The Host Inspector then offers **Connect without TLS verification**
for one attempt. Normal **Connect** still verifies, and the setting is off by
default and tied to the saved address and port. Turn it off in **Edit** to
remove the extra button. The exception allowance is not sent through ordinary inventory sync. Skipping verification can allow impersonation.

HTTP still requires Negotiate authentication with encrypted WinRM messages;
it has no TLS server certificate to verify. Shellumi does not turn off
message encryption, change Windows TrustedHosts, or automatically fall back
from HTTPS to HTTP. Switching between the two default ports on the same saved
host and account keeps its encrypted vault password; changing the hostname,
account, or port independently still requires a credential decision.

If Windows cannot verify the server over HTTP, use its verified DNS name and
a domain account for Kerberos on a trusted domain. Use a trusted WinRM HTTPS
listener for workgroup or IP-only connections. An open port or working RDP
login does not establish WinRM authorization. If the reported issue is the
PowerShell endpoint rather than trust, ask the administrator to check access
to the `Microsoft.PowerShell` remoting endpoint. See
[Microsoft’s WinRM security guidance](https://learn.microsoft.com/en-us/powershell/scripting/security/remoting/winrm-security).

WinRM opens in a tab alongside your other sessions. A saved password starts
the connection immediately; otherwise enter your Windows account and password.
Once connected, type at the **PS …>** prompt and press **Enter**. Commands and
their output remain in the scrollback, and the prompt shows the remote working
directory when the endpoint reports it. Use **Up/Down** for session-only command
history. The prompt and scrollback use your selected terminal color scheme,
font, and size. The WinRM heading, pane frame, and toolbar use the same
layout as SSH with controls for monitoring and disconnecting. The prompt stays
visible while a command runs; wait for it to finish before submitting the next one.

Commands reuse one remote PowerShell session, but this isn't a PTY. Interactive
program input (including `Read-Host`), full-screen applications, and remote tab
completion aren't supported. Type `exit` or `Exit-PSSession`, close the tab, or
choose **Disconnect** to end the session. Disconnect interrupts the local
request; a command already started remotely might continue on the Windows host.
Locking or switching the originating vault closes its WinRM tabs.

The authenticated session requires Windows PowerShell 5.1 on the Windows
client. The local helper uses only that installation’s system modules
and does not load custom or PowerShell 7 modules from the parent shell. macOS and Linux can keep the host profile but cannot open the session
in this version. Quick Connect, bulk group connect, session splitting, and
shared-vault WinRM credentials are not included.

After connecting, select **Monitor Windows resources (Experimental)** to
sample CPU, memory, and network through the already authenticated WinRM
session. It defaults off for each session and uses the interval under
**Settings → Monitoring**. The graphs show Windows host counters, not
RDP traffic. Network samples report bytes per second across active
adapters and may be absent on endpoints without those counters. Sampling
yields to commands and stops on disconnect.
The [CLI probe](../reference/cli.md#winrm-https-endpoint-check-experimental)
remains a separate, credential-free listener check.
