# <img src="../../resources/icon_pack/icons/48/regular/vaults.png" width="24" height="24" alt="Vaults"> Vaults & Multi-Window Isolation

[Docs Home](../README.md) / [User Guide](README.md) / Vaults

---

Every host, group, identity, snippet, tunnel, workspace, and session recording in Shellumi lives inside an isolated vault backed by its own physical encrypted Turso database (`default.db` or `<vault-id>.db`) and independent 256-bit Data Encryption Key (DEK).

## Local vs. Remote Vaults

- **Default Local Vault (`legacy-local`):** Created on first launch; stores your primary local inventory plus the encrypted **Discovery Directory** (`SyncVault.encrypted_directory`) listing other vaults' metadata (never their secrets or contents).
- **Additional Local Vaults:** Separate offline databases (e.g., `homelab`, `client-a`) with optional opt-in Google Drive personal E2EE sync.
- **Remote Vaults:** Bound to a specific self-hosted **Shellumi Server** deployment (`server_instance_id`, `server_vault_id`), keeping an independently encrypted local offline cache.

Saved host and identity passwords belong to the selected vault, not the default registry or Keychain. Remembering an unlock in Keychain is separate from saving a host login. To sync a personal vault, turn on Google Drive for that vault in **Settings → Synchronization**. Its saved passwords travel encrypted with the supported inventory. There is no separate password sync setting. Shellumi Server vaults use their own server connection.

## Multi-Window Vault Binding

The chevron beside the vault name opens the vault menu; clicking the name
opens Hosts. On Windows, drag the Shellumi logo area or empty title bar to move
the window. Double-click the same area to maximize or restore it.

- Open any vault in an independent window using `Cmd+Shift+N` (macOS), the **Vault Switcher** dropdown (`🗗`), or the **Command Palette** (`vault:open-new-window`).
- Each window displays its active vault badge (and server chip for remote vaults) in the top bar.
- Switching vaults or closing one window never alters or terminates another window's sessions.
- Cross-vault copying/moving requires explicit user confirmation so company credentials never mix silently.

## Database Upgrades

When you first open an encrypted vault after updating, Shellumi checks the database schema regardless of whether you used the app updater, installed a package manually, or built from source. If the schema changed, Shellumi verifies and publishes a local encrypted recovery copy before applying the upgrade. It applies the schema changes together; if they fail, Shellumi does not mark the vault as upgraded. No setup or reset is needed. If Shellumi cannot verify the copy, close other instances, check disk space and vault folder permissions, then reopen the vault. If an upgrade fails after a backup was created, keep both the original vault and the recovery copy; do not rerun setup to discard data.

The hidden `.<db-name>.schema-<old>-to-<new>-…` folder next to the database contains the pre-upgrade copy. It requires the original vault key and its matching manifest or unlock material. Keep it private. Do not copy over the live vault or change its schema version manually. For recovery, close all Shellumi processes and work from a **separate copy** of the backup database and its matching WAL, if present. Keep the original backup and the current vault intact; the older copy cannot contain changes made after the upgrade.

If an older build refuses to open a vault already upgraded by a newer build, use the newer Shellumi executable. The current schema is independent of the app's displayed release version. A fresh source checkout does not replace an older executable already running or on your PATH.

## Backup, Export, Rollback & CLI

```bash
shellumi-cli ~/vault.db vault status
shellumi-cli ~/vault.db vault export backup.shlv --passphrase "<pass>"
shellumi-cli ~/vault.db vault history
shellumi-cli ~/vault.db vault rollback <snapshot-id> --passphrase "<pass>"
```

See [`SYNC-004`](../project/known-issues.md#sync-004--full-vault-exportimport-does-not-consistently-preserve-stable-object-associations) regarding full-vault export/import associations and [`SEC-001`](../project/known-issues.md#platform-security--operational-gaps) regarding CLI `--passphrase` visibility.

### New shared team vault (experimental)

In **Create or Connect Vault → Remote Server**, select **Create a new shared
team vault**. Use a trusted HTTPS Server that supports stable-group vaults,
checked writes, and first-device key setup. This creates a new team vault;
it never picks an existing vault by name or copies personal credentials.
Open **Settings → Synchronization** to check setup. An interrupted key
submission can resume on the same enrolled device by syncing the vault again.
In **Settings → Synchronization**, select **Refresh shared inventory**.
Authorized members can use **New RDP host**, **New Group**, and **New Password
identity**. Select an existing entry to edit or remove it. A Windows identity
on a parent group can supply the login for an RDP host in a child group; a
dedicated host password applies only to that host. Inherited username may be
left blank. A stale edit asks you to refresh and reapply instead of
overwriting another device’s work. Shared RDP requires NLA and an operating
system-trusted certificate for the server hostname. Shared SSH/VNC launches
and rotation are not enabled by this editor.
