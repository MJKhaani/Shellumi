# <img src="../../resources/icon_pack/icons/48/regular/hosts.png" width="26" height="26" alt="User Guide"> User Guide

[Docs Home](../README.md) / User Guide

How to use Shellumi's desktop and CLI features.

---

| Topic | Description |
| :--- | :--- |
| [**Application Interface**](application-interface.md) | Top bar, navigation rail, tabs, Command Palette, and Unified Inspector |
| [**Hosts and Groups**](hosts-and-groups.md) | Managing hosts, groups, tags, search, sorting, and OpenSSH config import/export |
| [**Identities and Keychain**](identities-and-keychain.md) | Reusable identities, Keep/Replace/Remove credentials, and Known Hosts |
| [**Terminal**](terminal.md) | Tabs, split panes, broadcast input, search, zoom, and Mosh/Telnet/Serial |
| [**SFTP File Manager**](sftp.md) | Dual-pane transfers, drag-and-drop, permissions, and remote file editing |
| [**Remote Desktop (RDP & VNC)**](remote-desktop.md) | Connecting, scaling, panning, dynamic resizing, clipboard, audio, mic, and drives |
| [**Port Forwarding**](port-forwarding.md) | Local, remote, and dynamic SOCKS SSH tunnels |
| [**Snippets**](snippets.md) | Reusable parameterized scripts and batch execution |
| [**Workspaces**](workspaces.md) | Saved multi-pane and multi-session layouts |
| [**Vaults**](vaults.md) | Multi-vault isolation, locking, password rotation, and multi-window vaults |
| [**Team Management**](team-management.md) | Shared vaults, member roles, invitations, and device enrollment |
| [**Infrastructure**](infrastructure.md) | Provider records, discovered inventory, and Ansible import/export |
| [**Session Recording**](session-recording.md) | Asciicast v2 recording, playback, and export |
| [**Settings**](settings.md) | Preferences, storage paths, shell integration, and diagnostics |
| [**Troubleshooting**](troubleshooting.md) | Common connection, keychain, remote desktop, and sync issues |


## Compact Inspector

The shared desktop Inspector uses smaller text, controls, and padding across
Hosts, Groups, Identities, Snippets, Port Forwarding, Workspaces, Vaults,
Providers, Team Members, and live sessions. Its header and actions stay fixed
while the body scrolls. Short fixed choices such as forwarding mode, workspace
preset, provider, and role use compact segments with arrow-key navigation.
Longer lists keep combo boxes. View and edit modes keep existing permissions
and unsaved-change handling.

New standalone identities show only the selected Password, SSH key, or Agent
fields. A blank replacement keeps a saved password or key passphrase. The
ordinary identity editor does not change credential storage or convert an
existing SSH key into another method; create a new identity instead. Existing
device-only and vault-portable identity distinctions still apply.
