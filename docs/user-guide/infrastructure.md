# <img src="../../resources/icon_pack/icons/48/regular/infrastructure.png" width="24" height="24" alt="Infrastructure"> Infrastructure Discovery & Inventory

[Docs Home](../README.md) / [User Guide](README.md) / Infrastructure

---

Shellumi provides file- and CLI-based infrastructure inventory parsers (`AwsEc2Parser`, `AzureVmParser`, `DigitalOceanParser`, `AnsibleInventoryEngine`) to import cloud and automation inventories into your local vault without overwriting existing custom host settings.

> [!NOTE]
> **File-Based Parsing vs. Live Cloud Polling:**
> Current support parses **exported JSON/inventory files** (`infra discover ... --file`) and **Ansible INI/YAML** files (`infra ansible`). Desktop Cloud Providers reads live AWS EC2, Azure VM and DigitalOcean Droplet inventories. The CLI still uses exported files. Live background polling and external audit connectors (such as Vanta) remain **Planned** (`REQ-INFRA-001`..`004`).

---

## Supported Providers & Workflows

- **GUI:** Open **Discovery** from the sidebar. **Self-Hosted** reads switches and hypervisors, **Cloud Providers** reads a live cloud inventory and previews it before import, and **Ansible** exports the current vault inventory. The three icon-and-text tabs sit to the right of the **Discovery** label in the shared page header. The active tab is underlined; use Left/Right to switch tabs when the tab strip has keyboard focus.
- **Open Infrastructure & Cloud Manager** opens **Cloud Providers** directly. The old saved-source Sync view is no longer used for desktop discovery. Existing hosts and provider records are left unchanged.

The Self-Hosted and Cloud source pickers use the same provider cards. In both
flows, **Change source** or **Change provider** sits beside the active provider.
Provider cards keep the Connect action inside their border, even when the
description wraps. Connect forms move the illustrated help card below the form
on narrow windows.
On wide JumpServer screens, the sign-in and authenticator cards align at the
top and bottom.

### Live Cloud Providers (experimental)

1. Select the **AWS EC2**, **Microsoft Azure**, or **DigitalOcean** card.
2. Enter the provider's read credential and choose **Read inventory**. AWS needs
   a region, access key ID, and secret access key; temporary credentials also
   need the session token. Azure needs a subscription and either a service
   principal (tenant ID, client ID, and client secret) or an ARM access token.
   DigitalOcean needs a token scoped to Droplet reads. Credentials are only
   used for this request, not saved in the vault or used to connect to guests.
3. In **Review & import**, filter by name, address, location, or OS. Choose one
   IP for hosts with multiple addresses. Use **Hide hosts without IP** to
   remove addressless rows from view. Linux offers SSH, Windows offers RDP,
   and unknown guests need an explicit choice. Bulk selection only selects
   visible rows that already have a usable address and connection type.
4. In **Import settings**, select a compatible vault identity for each
   selected connection type. The selected hosts inherit those identities from
   the named destination group. Choose the group name and explicitly import.
   The import requires an unlocked local personal vault and does not
   overwrite existing hosts. No services are probed on the discovered hosts.

- **CLI:** Use `shellumi-cli <database-path> infra ...` to add/sync provider records, discover from exported files, and import/export Ansible inventories.

### Practical Examples (Sanitized)

```bash
# Parse an exported AWS EC2 JSON inventory and import discovered hosts
shellumi-cli ~/vault.db infra discover aws --file ec2-instances.json --import-all

# Parse Azure VMs preferring private VPC/VNet IP addresses
shellumi-cli ~/vault.db infra discover azure --file azure-vms.json --private-ip

# Parse DigitalOcean Droplets
shellumi-cli ~/vault.db infra discover digitalocean --file droplets.json

# Import / export Ansible inventory (INI or YAML)
shellumi-cli ~/vault.db infra ansible import --file hosts.ini --format ini
shellumi-cli ~/vault.db infra ansible export --format yaml --output inventory.yml
```

Example sanitized Ansible INI (`hosts.ini`):

```ini
[web]
web-01 ansible_host=203.0.113.10 ansible_user=deploy ansible_port=22
web-02 ansible_host=203.0.113.11 ansible_user=deploy ansible_port=22
```

---

## Collision Handling, Credentials & Troubleshooting

- **Collision & Customization Safety:** Re-importing inventories preserves local host customizations rather than blindly overwriting credentials.
- **Credential Hygiene:** Provider API tokens configured via `infra provider add --token <t>` are stored encrypted and excluded from plaintext diagnostics (prefer avoiding `--token` on shared hosts per [`SEC-001`](../project/known-issues.md#platform-security--operational-gaps)).
- **Common Errors:**
  - *Parse Error:* Ensure AWS/Azure/DO files match standard CLI JSON output (`aws ec2 describe-instances`, `az vm list`, `doctl compute droplet list --output json`).


## Managed Discovery (experimental)

Open **Discovery → Self-Hosted** and choose a source card. **Open Discovery**
in the command palette opens the same view. The two stages are **Connect** and
**Review & import**. **Change source** returns to the cards. For CDP, enter one switch IP
and use the searchable **SSH identity** combo box to select a compatible vault
identity or choose **Create identity…** below the scrollable results. You can
create one without searching first. VM import identities use the same picker.
During review, the identity form temporarily replaces the results. Create or
cancel to return to the same selection. If the switch refuses an SSH
exec request, Shellumi retries once using a normal Cisco CLI session on the
same switch. It disables paging for that session only and runs the same CDP
read. Discovery reports host-key, authentication, algorithm, and channel
failures separately; it does not answer keyboard-interactive or MFA prompts.
Choose **Discover neighbors** to read the first switch’s CDP neighbors.
With **Multi-hop** off, use **Read neighbor** on individual rows. Verify
unfamiliar fingerprints against a trusted source, save them, and retry that
row. A changed key blocks the manual read.

With **Multi-hop** on, Shellumi checks the seed's SSH key, reads its CDP
report, and checks the next layer's keys without sending login credentials.
Select trusted switches together, or select missing keys in bulk only after
independently verifying each fingerprint. Eligible changed keys show both
fingerprints and must be approved individually. A switch that is skipped,
unreachable, or fails verification is not used to explore further. Each
completed layer can lead to another key review; there is no depth cutoff,
but a run stops at its bounded address or preview budget. Select **Finish
with results so far** to stop at a layer. In **Review & import**, name the
group and choose which discovered switches to create. Discovering or saving
a key does not import a host.

For ESXi or vCenter use the HTTPS management origin and a scoped read-only
account. For Proxmox VE, enter its HTTPS management origin (default port
8006) and choose **Username & password** (include the realm, such as
`operator@pve`) or **API token** (a scoped token ID and secret). If the server
requires a supported authenticator code, enter it in the same Connect stage.
Shellumi uses a temporary ticket for password sign-in; it does not create an API
token or keep the management credential. For other MFA methods, use a scoped token.

Use the certificate hostname and trust the server's certificate chain in the
OS. Proxmox, vCenter, and standalone ESXi can opt into **Skip TLS verification
once** for one discovery attempt. Only enable this for a server you already
trust: an impostor could capture your sign-in details. The exception clears
when the attempt starts or the endpoint/source changes. For VMware, check that
the button says **Read VM inventory without verification** before clicking.
The switch returns to Off even if the request fails. A failed attempt reports
whether verification was skipped. For a timeout, check network access and
server availability. The error
identifies the API operation where the server rejected the request or returned
an unexpected response. You can report the operation without sharing credentials
or the raw response. Separately select or create the identities for VM SSH or RDP.
Proxmox lists QEMU VMs, not LXC containers, with a 256-VM limit. If a VM
has no reported IP, check QEMU Guest Agent and the account or token's guest-agent
permissions (`VM.GuestAgent.Audit` on VE 9, `VM.Monitor` on VE 8), or enter
a verified IP. These permissions are separate from `VM.Audit` for inventory.
A missing or ambiguous guest IP needs manual selection in the preview. VMware
shows up to 128 reported address hints per VM, keeping the primary IP when
available. Use the scrollable IP picker for multiple hints, or enter another verified
address by hand. If the page or
object limit is reached, or the preview reaches its 1,024-row cap, use a
management account with narrower inventory permissions.
Reading inventory only makes a preview. Scroll one list while the destination
group, selection totals, and Import action stay at the bottom. vCenter shows
the ESXi host in its own column; standalone ESXi does not create host subgroups.
In a large VM inventory, use
**Multiple IPs only** or the previous/next arrows to visit multi-address VMs
one at a time. **Hide VMs without IPs** removes addressless VMs from the list
and the current import without deleting anything. A powered-on VM can also
lack a reported address. Turn the filter off to enter a known address manually.
Discovery uses OS information reported by the provider, not a network service
probe. Reported Windows guests offer RDP only, recognized non-Windows guests
offer SSH only, and guests labeled **OS unknown** offer both. To add an
unusual connection, such as SSH on Windows, create a host manually.
vCenter cluster services (vCLS) system VMs are excluded from discovery.
Use **Select all shown** to select filtered rows that already have a chosen
IP: RDP for Windows, SSH otherwise. Existing per-row choices stay unchanged.
VMs with multiple address hints still need an explicit IP choice before bulk
selection includes them. **Select none** clears picks even outside the filter.
Name the destination group in the pinned footer. For VM discovery, use
**Import settings** to assign a group identity for each selected connection
type. Discovery credentials and VM sign-in identities remain separate. Cisco imports use the shared SSH identity from the source settings.
Filtered-out selections still count toward import unless you clear them or
hide VMs with no IP. After saving, choose **Open group in Hosts**. Profiles with
inherited credentials show **Group login** rather than a literal username.

vCenter creates one subgroup under the named destination group for each ESXi
host represented by imported VMs. Each selected profile goes under its ESXi
host. A missing host reference goes under **Unassigned**. Empty ESXi hosts do
not create subgroups. All subgroups inherit the parent identities. Discovery
does not probe VM services.
Supported operating systems get a matching icon when CDP or the management
API provides enough information. VMware uses guest metadata or the configured
guest type; Proxmox can use available QEMU guest-agent OS metadata. If the OS
is unknown, the app uses its generic icon. A manual host-logo choice always
takes priority over the discovered hint.

You can create and select a password identity inline in an unlocked personal
vault even when ordinary Google Drive sync is on. Its password stays in the
device credential store; ordinary Drive sync does not copy it. The separate
[encrypted credential backup](hosts-and-groups.md#back-up-host-credentials-to-google-drive)
can include eligible password identities from the selected encrypted personal vault.
Errors appear next to the relevant controls; close them without losing your
draft or copy the error for troubleshooting.

Import still requires an unlocked personal vault without ordinary Google Drive
sync. Ordinary Drive cannot preserve all imported group links, and managed
import does not write to shared Server vaults. Discovery explains this before
importing; reviewing results and choosing credentials do not change sync settings.
Existing profiles are not overwritten or silently moved. This flow does not
change the vault schema. Live-provider and native Windows acceptance are
still pending.

## JumpServer import (experimental)

Open **Discovery → Self-Hosted** and choose the **JumpServer** card. To start
with a different provider, select **Change source**. The discovery steps are
progress indicators, not a second set of provider tabs.

1. **Connect.** Enter the HTTPS origin and your JumpServer username and
   password. Optionally specify an organization UUID. Choose the installed
   release (3.10 LTS, 4.10 LTS, or 5.x) before signing in. Shellumi does not
   auto-detect it in this flow. The six-digit code field is visible but
   disabled before sign-in. If JumpServer requests an OTP, the connection
   details stay locked and the field activates. Paste or
   type into one field; Shellumi displays the digits in groups of three.
   **Cancel & edit** lets you change the details and start a new sign-in.
2. **Credentials.** Review account usage, then choose **Read and compare
   passwords** if you want to verify exact matches. If JumpServer requires a
   separate confirmation before releasing saved passwords, type or paste a fresh
   six-digit code into **Password-access OTP** above **Filter credentials**,
   then choose **Verify access**. This is not a second sign-in. Passwords are never displayed or
   retained by comparison. Set an exact match to **Reusable identity** when
   you want the imported hosts to share it; otherwise passwords stay
   host-specific. A shared username or account template is not proof of a
   match. Shellumi checks the selected passwords still match before committing.
3. **Assets.** Filter one scrollable list by text, protocol, or selected assets.
   **Select filtered assets** selects all matches, not only the rows on
   screen. Choose a credential where several are available and configure any
   ambiguous protocol. Enter the **Group name** and review the totals below
   the list before choosing **Import**. Existing hosts are not overwritten.
   Shellumi does not probe or connect to assets during discovery.

You do not need to create an API token for username/password sign-in. **Use an
API token instead** supports Bearer and private tokens in deployments that
permit them. Password sign-in and password retrieval require verified HTTPS.
**Skip TLS verification once** is only for token-based inventory; it never
permits password retrieval. See the [JumpServer REST API guide](https://www.jumpserver.com/docs/developer-guide/rest-api)
for account and organization permissions.

If the password confirmation expires before import, Shellumi returns you to
Credentials to verify again and keeps your asset selections. Nothing is saved
when a requested password is unavailable. Configure the affected account to
enter an authorized password manually or **Ask when connecting**. The login
password, API token, OTP and temporary session are never saved. Imported asset
passwords are encrypted in the active personal vault.

SSH keys, certificates, browser-only sign-in and non-OTP MFA methods, non-SSH/RDP asset protocols,
and shared Shellumi Server vaults are not supported by this importer. A
password policy denying secret view is always respected.

The import creates direct host profiles, not connections brokered or audited
by JumpServer, and the
imported copies do not follow JumpServer password rotations. Only use the
import for assets your policy permits managing outside JumpServer.

If JumpServer returns the same record more than once, Shellumi displays it
once. If rows share an ID but disagree, Shellumi leaves out that asset or
account rather than guessing which is current. The preview warns that it
may be incomplete. Refresh Discovery if an expected item is missing.

If inventory fails after sign-in, set **Settings → Diagnostics → Log level**
to **Trace**, retry, and look for **JumpServer inventory failed** and the
preceding JumpServer API entries in Event Viewer. These distinguish a failed
asset or account request, HTTP rejection, unreadable response, pagination
problem, and timeout without logging passwords, tokens, codes, URLs, or
response bodies. Restore your usual log level after troubleshooting.
