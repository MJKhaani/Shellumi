# Next-release manual acceptance

[Docs Home](../README.md) / [Release Candidate checklist](release-candidate-checklist.md)

These are development-branch scenarios, not a passed acceptance report. Use a disposable OS account or separate test data directory and synthetic credentials; back up existing vault files and manifests before opening schema 34.

| Area | Scenario | Expected behavior |
| --- | --- | --- |
| Build | Run `cargo fmt --all -- --check`, `cargo clippy --locked --workspace --all-targets -- -D warnings`, then build with `cargo build --locked --release -p shellumi-app` | Clean compile before using real data |
| Nested host browsing | Open a parent that has no direct hosts but contains hosts two or more levels down. Repeat in Grid and List, apply a tag and search term, then open a child and return using the breadcrumb. Open the parent’s Inspector. | Parent lists all descendant hosts once, excludes siblings and ungrouped hosts, and shows only direct child groups. The count and Inspector include the full subtree; Inspector bulk connect still targets direct members only. Search and tags narrow visible hosts. |
| Workspaces inventory (not tested natively) | Switch between Grid and List using the icon beside **New workspace** at minimum and wide window widths. Reopen the page and restart the app. In both views, use **Open**, **Edit**, and **Delete** on a disposable workspace. | View and creation controls stay grouped, the selected view persists, and no Duplicate action is offered. Delete still asks for confirmation; editor and launch behavior are unchanged. |
| Legacy SSH panes in workspaces (not tested natively) | Save a layout with two SSH lab hosts that only offer a supported legacy KEX. Reopen with legacy compatibility on, then off. Repeat with an unknown key, a changed key, and a declined prompt. | The workspace uses the same legacy setting and host-key approval as individual saved SSH connections, prompts in pane order, and starts no pane after a canceled or failed check. Unapproved keys are not saved and credentials are not sent. |
| Migration | Open a copy of a schema-33 vault with nested groups and both identity slots | Groups, host associations, identity slots and stable IDs preserved across reopen |
| Groups | Create a root/child/grandchild; rename and move them; attempt a cycle and delete a parent with children | Renames preserve links; invalid moves/deletes rejected |
| Credentials | Connect with explicit host identity and inherited group identity; remove a host-assigned identity | Missing explicit identity blocks connection rather than falling back |
| Local backup | Export a nested group inventory with hosts, two identity slots and a startup snippet; restore into empty matching test vault | IDs and links remapped; local passwords/keys not exported; existing backup file never overwritten |
| Backup rejection | Try wrong password, wrong vault, existing destination inventory and unsupported linked entities | Restore or export rejected without silently losing supported records |
| Flat Drive | Use two isolated installations with different local identity/host row IDs; export and reconcile | Stable identity references resolved; local secrets never imported from the other device |
| Cloud compatibility | Attempt extended group sync in a Drive-enabled/server vault | Existing compatibility guard refuses unsupported formats |
| Server | Replay two different stable host IDs with the same display name, replay tombstones and mismatched record bindings | No name-based overwrite/deletion; mismatched record fails without advancing the cursor |
| Wizard appearance | At minimum window size, preview Light and Midnight Blue, switch terminal palettes, go Back, review, then launch. Repeat with Keep current settings or close before launch. | Draft changes do not affect existing windows before finalization. Selected looks and an explicit legacy SSHv2 opt-in persist on this device; skipping preserves preferences and never enables SSHv1. |
| Wizard | Restore a disposable cloud snapshot with the correct password, then a damaged snapshot | Correct snapshot restores; failed import does not retry writes with another password; inspect file/keychain recovery separately |
| Updater | Select Stable/Preview in Settings → Updates, restart, enable startup checks, restart | Channel and opt-in persist; discovery does not install automatically |
| Signed staging | Use a disposable Ed25519 key and signed newer package; tamper with staged package or signature | Valid download stages; altered metadata/package fails reverification |
| Windows experiment | Enable `SHELLUMI_EXPERIMENTAL_PORTABLE_UPDATE=1`, download a signed newer Windows bundle, finish transfers, close sessions and extra windows, then choose Install & restart | New installation launches from a distinct user-local directory; old executable and shortcuts retained; inspect `updates/last-installation.txt` |
| Windows refusal | Postpone restart, close the initiating dialog during preparation, and try an unsigned or modified package | Postponement never authorizes the helper; invalid package is not executed |
| macOS / Linux | Verify signed package download and open staged folder | Manual DMG/DEB installation only; no unattended elevation |

Full workspace tests and native/live-server tests remain required before release. See [Update signing](../development/update-signing.md), [known issues](../project/known-issues.md), and the [roadmap](../project/roadmap.md).

## Updater dialog

- Download a disposable signed fixture, hide and reopen the progress view, cancel during a stalled transfer, and verify incomplete staging is removed. Select **Restart later**, quit and relaunch without network, and reopen Updates; verify no install ran and the authenticated package is still offered. Tampering must never reach Ready.
- Check the Windows restart refusal with another window, an unsaved editor, active sessions and transfers, or insufficient supporting configuration. Verify the process exits normally only after explicit approval. On macOS/Linux verify installer handoff, not in-place restart. Native acceptance: **NOT TESTED**.

## About and Shell Integration settings

- At minimum window size and in Light and Graphite Dark, open **About Shellumi** from Settings and the application menu. Open the license dropdown and confirm the text and Copy button stay in place. Select a bundled license, scroll its text, and confirm **Copy license** matches the selection. Open **What's New**, click **Done**, and verify the same Settings category returns.
- Switch Zsh, Bash, and Fish in **Shell Integration → Set up a shell hook**. Confirm **Copy setup command** matches the chosen shell, **Preview script** opens and closes without running a command, and the page remains scrollable. From an active terminal, open the category through the Command Palette and check **Prompt Markers**. Scroll to the password prompt and autocomplete sections on the same page without transmitting input to the terminal.
- The graphical harness checks that opening the license menu leaves the license text bounds unchanged and renders the compact Shell Integration page with a hook preview open. Native interaction and clipboard acceptance: **NOT TESTED**.

## Notification and update settings regression checks

- NOT TESTED: In a local test vault, focus Group on a new host and confirm the five largest subtrees appear. Filter, choose via keyboard, then type a new group name. Cancel to verify no group was created; save to verify both group and host exist. Check compact-width focus and legibility.
- NOT TESTED: Enter a username and password, follow the inline suggestion, and verify that saving the same credentials on a second host reuses the first identity. Verify that a different password or another vault does not reuse it.
- NOT TESTED: Create separate SSH and Windows identities inside the Group Inspector, save, and check that SSH and RDP hosts inherit only the correct slot. Check that a blank username follows updates to the assigned identity and that explicit host credentials and Ask on Connect still override group auth.
- NOT TESTED: Create an identity with the inspector open at minimum window size; the transient notice must occupy layout space at the bottom of the primary workspace, never cover Save or Connect, and Dismiss must clear it immediately.
- NOT TESTED: Open Settings → Updates and verify the installed version, channel, startup check, manual check and signed-download controls. About must not contain update controls.
- Native OS notifications, migration consent and synchronized group hierarchy acceptance remain separate work items.

## Synchronization regression checks

- On two disposable installations, create multiple same-version Drive conflicts, including a changed saved password. Verify no choice is selected, Apply stays disabled until every item is reviewed, field labels never show credential values, Cancel writes nothing, and a manual sync reopens review. Revalidate reviewed choices if either copy changes before Apply.
- Verify server pull/push and cursor-expiry recovery with the store explicitly scoped to the registered vault.
- Replay an incoming identity whose name collides with an unrelated local identity. Preserve both identities and their separate stable IDs; do not bind credentials by the colliding name.
- Restore an authenticated snapshot containing legacy encrypted records. Verify its original publication before normalization, then authenticate the transformed local snapshot without claiming it is the original publication.
- Confirm that wrong-vault and tampered-publication checks still reject invalid inputs. Live two-device and server verification remain pending.

## Upgrade with coexisting legacy and modern data

- Upgrade a disposable v0.0.1-alpha installation containing a valid modern vault and a legacy database with no migration receipt. Unlock and explicitly retain the legacy database, finish setup, and reopen the app.
- Verify the modern vault opens, both legacy database and sidecars are unchanged, and no migration receipt is fabricated. Check interrupted or corrupt migration and discard journals still block startup.

## Desktop layout regression checks

- Check that the sidebar toggle sits immediately before the logo, restores navigation after hiding it, and agrees with the keyboard shortcut. On Windows and client-decorated Linux, double-click the logo area and empty title-bar space to maximize and restore, then check dragging and each interactive button. On macOS verify the native double-click preference and traffic lights. Check Linux desktop-provided title bars separately. Native interaction remains untested until recorded.
- On Windows at 100%, 125%, 150% and 200% display scaling, switch among Connections, Terminal, Security and Synchronization. Read-only values and interactive controls must stay inside their own rows; shrink and maximize the window and test scrolling.
- Switch Keychain and Known Hosts between list and grid modes. Verify compact cards, aligned icons and labels, long names, sorting and identity editing. Check both dark and midnight themes.
- Open the default local-shell combo box, choose an available shell, restart, and launch a local terminal. Verify the selector persists independently of shell process execution.

## Legacy SSH interoperability

- Connect to an older trusted Cisco switch offering only `ssh-rsa`. In the host inspector, edit the host, open Advanced Settings, enable legacy RSA host signatures, save and reconnect.
- Verify the exception applies to SSH and SFTP for that host, not other hosts. Unknown fingerprints still require approval and changed fingerprints remain rejected. Disable the exception when the server supports modern signatures.
- Verify synchronization never enables the exception on another device and does not erase the existing local choice.

Formatting must pass for the exact release commit before packaging; screenshots and hardware acceptance remain separate from compilation checks.

## Optional resource and reachability monitors

- **NOT TESTED:** Open Personalize on a fresh device, check that all three toggles are off and Terminal resources is marked Experimental in both the wizard and Settings, and confirm the charts/host indicators are labeled examples. Use Back and Keep current settings, then finish and confirm only explicit choices persisted.
- **NOT TESTED:** From Settings → Monitoring enable each feature independently, adjust intervals and reset the category. On a disposable Linux host with a known SSH key and approved key-based login, confirm the live CPU, RAM and network line graphs, text-only hovers and unavailable/stale states. Resize with and without the inspector open; the strip should stay one line tall with equal graph widths and no terminal overlap. Confirm unsupported transports do not show invented data. Check that vault lock or tab change stops collection.
- **NOT TESTED:** Connect to a disposable macOS host with a saved password and then a key. Verify CPU, memory and network, and no new background password/Keychain prompt. Try an already-open terminal after turning monitoring on, reconnect, and verify monitoring stops on disconnect or vault lock.
- **NOT TESTED:** From a Windows client, connect to a trusted direct Linux host with experimental monitoring on and the separate host option off. No additional monitoring login should occur until selecting **Start separate SSH monitor**. Verify the foreground connection stays live, resources populate without reconnecting, and the choice is not persisted after closing the pane. With two panes, verify only the chosen pane starts a monitor.
- **NOT TESTED:** Connect to a trusted saved switch for each of IOS, IOS XE, and NX-OS, with experimental monitoring and separate SSH monitoring enabled. Confirm the reported CPU and memory against the CLI and verify physical port rates after two samples, with no input in the interactive pane. Check the server logs for exactly one additional SSH login across several polls; then close the terminal or switch tabs and confirm the monitoring connection closes. Verify an unknown or changed key, a denied command, and a disabled separate route fail without prompting or modifying trust. ICMP reachability remains independent. On devices that deny noninteractive command execution, confirm Shellumi reports unavailable instead of a false credential failure. With terminal and logo monitoring enabled on a server that accepts only one SSH session channel, verify that Shellumi stops auxiliary probes without closing or writing into the foreground shell.
- **NOT TESTED:** Open Hosts with saved lab hosts and a host that intentionally does not answer ICMP. Compare the icon outlines in Grid and List. A reply should give the OS logo a steady green border plus a recurring two-beat expanding halo without moving the logo or row; no reply should stay amber, with the icon tooltip saying no reply rather than offline. Check that protocol and custom host icons have the same frame size and shape within each view. With the Hosts inspector open, confirm short names stay fully readable, long names are clipped to their card with the full name on hover, and Grid/List toggling preserves labels. Check invalid destinations, a jump-only host, vault switch, moving away from Hosts and turning the feature back off. Cover Windows, macOS and Linux ping behavior separately.

## Host logo selection

- **NOT TESTED:** With detection off, add/edit a host and select an icon. Verify it appears in Grid and List, survives restart, and remains selected when detection is turned on. Change to **Automatic / protocol icon** and verify the fallback before a connection.
- **NOT TESTED:** With resource graphs disabled but automatic logos enabled, open an already-trusted lab Linux SSH host with noninteractive key authentication. Verify its distro icon appears when you return to Hosts. Verify an unrecognized OS, a jump-only host and an RDP-only host are not guessed from the host name; changing vault or disabling detection clears inferred results.

### Automated monitoring acceptance

Linux CI exercises the production SSH probe against disposable loopback OpenSSH with generated, strictly pinned identities, including bounded failures, and the production ICMP subprocess against loopback. The graphical GPUI harness opens Personalize and activates all three actual monitor switches by keyboard, verifies they only update a wizard draft, and checks preference persistence and skip behavior. Linux and macOS both run the native harness, including a host-card text check for a fully visible short label and unwrapped long label. The resource graph paint test verifies that all three equal-width plots paint a connected stroke for the populated sample history. Its native paint check verifies that the outline follows the actual logo bounds and the halo expands twice without changing the frame bounds. macOS CI also runs the production Darwin collector command locally and validates its real CPU, memory, and network output. These fixtures do not certify a particular real-device route, macOS or Windows ping behavior, or manual visual fit and hover behavior across window sizes.

To run these fixtures explicitly in a disposable Linux desktop environment:

```bash
cargo test --locked -p shellumi-app --lib monitor_acceptance_loopback -- --ignored
cargo test --locked -p shellumi-app --lib native_ping_loopback -- --ignored
python3 scripts/gpui-supervisor.py --test gpui_monitoring_harness --features monitoring-acceptance --mode graphical
```

The SSH fixture requires system OpenSSH tools and a usable `/run/sshd`. ICMP requires a native Linux ping helper with loopback permissions. The graphical fixture requires a supported desktop display; Linux CI uses Xvfb.

The editor discard fixture uses separate GPUI updates for editing and navigation so field notifications are delivered between those actions, as in the app. A separate graphical fixture verifies that the actual discard and delete backdrops create a viewport-sized blocking hitbox in GPUI. In a native pass, click both the dimmed area and the Discard button with a host card underneath; the underlying host should not become selected. Check the same behavior when canceling a delete confirmation.

For Windows visual acceptance, open the Command Palette in light and dark themes at 100% and 125% scaling. Check that the top and bottom corners have one continuous rounded outline and that the header and footer dividers stay inside it.

### Drive-first setup

- **NOT TESTED on live Drive:** Starting on a clean device, confirm that **Check Google Drive** lists backups without creating `default.db` or a new Keychain vault entry. Check a wrong password, a supported older backup, and an unsupported backup. Verify the supported backup opens under the current schema with credentials and data intact before the upgraded revision appears.
- **NOT TESTED on live Drive:** Interrupt the upgrade upload and verify that the restored local vault and original Drive revision remain usable. Start fresh from the failure screen, enable sync, and confirm an independent backup history appears without changing the old one.


### Scheduled Google Drive sync (live: NOT TESTED)

With an isolated personal vault and test Drive account, grant Drive consent, enable **Automatic sync**, and choose **5 min**. Relaunch with the vault locked: no upload should start before unlock. After unlock, observe one background run and another at the selected interval. Confirm changing the interval reschedules and manual sync does not overlap the timer. Turn automatic off, switch vaults, lock the registry, and revoke consent in separate trials; verify no further steps start for the old run, allowing already-sent HTTP requests to complete. Edit a host during a delayed sync and verify it remains unchanged by the older response. Test conflicting edits on two devices and verify scheduled sync stops until review.
