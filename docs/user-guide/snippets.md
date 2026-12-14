# <img src="../../resources/icon_pack/icons/48/regular/snippets.png" width="24" height="24" alt="Snippets"> Snippets & Batch Automation

[Docs Home](../README.md) / [User Guide](README.md) / Snippets

---

Snippets are reusable, parameterized command templates stored inside your encrypted vault (`SavedSnippet`). Open an existing terminal and use **Review and run…** to check the command and its target before sending it.

## Prerequisites & Access

- **GUI:** Open **Snippets** from the left navigation rail to create, edit, search, or delete snippets in the right-hand **Inspector**.
- **CLI:** Use `shellumi-cli <database-path> snippet ...` for rendering, previews, and sequential/parallel batch execution.

---

## Browse and share packages

Snippets uses the same grid/list switch, search, and right-hand Inspector as the
other vault views. Package cards use stacked code panels, while individual snippets
use the code-braces icon. Hover over a grid card to read its full title and description.
Package cards appear above the snippets. Select one to
browse its contents and open its Inspector, or select **All snippets** to clear the
filter. Unassigned older snippets can appear together as a **Tag group**.
For a snippet assigned to a named package, tags remain searchable without
creating duplicate package cards.

1. Select **New package** to open the Inspector. Enter a name, **OS or platform**, and **Shell or device CLI**. A package can be empty. Choose **Any** for a dimension your snippets do not require. Open a saved package and select **Edit package** in its Inspector to rename it or change what terminals it matches. Renaming keeps its snippets.
   In **New snippet** or **Edit snippet**, open the **Package** dropdown and type to filter existing packages. If you do not choose one, the personal vault uses **General** (unrestricted by default).
2. Select a package and use **Export selected package as JSON** in the toolbar.
   Review your scripts for hard-coded credentials before exporting: the file
   is not encrypted. Shellumi excludes vault/host references and declared
   secret defaults, and refuses a package with inline secret defaults.
3. Use **Import snippet package** and select a Shellumi package JSON file.
   Import does not run commands or overwrite existing snippets. It is not a
   Termius-account transfer and does not import your credentials.
4. Package definitions, compatibility, and membership are carried by the same encrypted personal vault snapshot as snippets when Google Drive sync is enabled. No separate package sync switch is required. Typed package editing and sync are supported for personal vaults. Existing vaults are not cleared or reclassified during upgrade.

## Remove legacy snippets

In an unlocked personal vault, use the trash icon in the **Snippets** toolbar
(**Remove legacy snippets**). Confirm the count to permanently remove snippets
that do not belong to a saved package. This includes old tag-only collections;
it keeps snippets assigned to saved packages, including **General**. Any host
startup links to removed snippets are cleared. Other vaults and existing backup
revisions are not changed. Upgrading Shellumi does not run this cleanup automatically.

## Match packages to the active terminal

The terminal **Snippets** panel defaults to compatible packages for that pane. A Linux/Zsh pane can show **General**, a **Linux / Any shell** package, and a **Linux / Zsh** package. It does not show Bash-only or Cisco CLI packages. Cisco IOS, IOS XE, and NX-OS are separate selections. Unknown platform or shell information matches only **Any** for that field; Shellumi does not guess the shell from a login preference.

Use the **OS** and **Shell** controls in the terminal’s **Snippets** panel to
override detection for that pane, or select **All packages** to show
incompatible and older unclassified snippets. Remote shell auto-detection
requires the current optional Shell Integration hook; it does not infer the
shell from your remote account’s default. Filtering does not connect to hosts
or execute anything.

## Save targets

Open a saved snippet in **Snippets** and choose **Add targets** in the
Inspector. Select saved terminal hosts and save. This does not connect to them
or run anything. In **Review and run…**, choose one already-open terminal pane;
matching saved targets appear first. Check both the command and selected pane
before selecting **Run**. Targets are encrypted device-local preferences for
unlocked personal vaults. They are not included in JSON packages or synced.

## Import the starter collection

When an unlocked personal vault has no snippets, open **Snippets → Import starter snippets**. The optional collection adds three read-only commands each for **PowerShell**, **CMD**, **Bash**, and **Zsh**. None run on import. Choose the entry for the shell you are actually using; the pack is not filtered by operating system.

Imported commands are ordinary editable snippets in the active vault, grouped into packages for Bash, Zsh, PowerShell, and Windows Command Prompt. The button hides when the vault has snippets (even if a search finds none). Import does not overwrite existing snippets and is not offered in Shellumi Server vaults.

## Step-by-Step: Creating & Parameterizing Snippets

1. Click **New Snippet** in **Snippets**.
2. Enter **Name** (e.g., `check-service`), **Command** (e.g., `systemctl status {{service}}`), optional **Description**, and **Tags**.
3. Click **Save**.
4. To run on SSH connect, open a host in **Hosts → Edit** and select the snippet under **Startup Snippet**.

### Template Variables & Safety

- Explicit `{{variable}}` placeholders let you supply parameters at execution time (`--var key=value`).
- Always preview rendered commands (`--preview` or `--dry-run`) before running across production hosts.
- **Important Redaction Limit:** While Shellumi avoids logging secret input parameters in plaintext, **remote shell output is not guaranteed to be fully redacted** if a command echoes secrets back to stdout/stderr.

---

## Fictional Examples (CLI)

```bash
# Create a parameterized snippet
shellumi-cli ~/vault.db snippet add check-service "systemctl status {{service}}" --description "Check systemd unit" --tags ops

# Preview rendered command without executing
shellumi-cli ~/vault.db snippet render <snippet-id> --var service=nginx --preview

# Dry-run parallel batch execution across two hosts (max concurrency 2)
shellumi-cli ~/vault.db snippet batch <snippet-id> --hosts web-1,web-2 --var service=nginx --policy par --concurrency 2 --dry-run
```

- `--policy` accepts `seq` (sequential) or `par` (parallel, bounded by `--concurrency`).
- Batch execution supports cancellation before or between host runs.
