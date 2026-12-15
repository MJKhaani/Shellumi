# <img src="../../resources/icon_pack/icons/48/regular/infrastructure.png" width="24" height="24" alt="Infrastructure"> Infrastructure Discovery & Inventory

[Docs Home](../README.md) / [User Guide](README.md) / Infrastructure

---

Shellumi provides file- and CLI-based infrastructure inventory parsers (`AwsEc2Parser`, `AzureVmParser`, `DigitalOceanParser`, `AnsibleInventoryEngine`) to import cloud and automation inventories into your local vault without overwriting existing custom host settings.

> [!NOTE]
> **File-Based Parsing vs. Live Cloud Polling:**
> Current support parses **exported JSON/inventory files** (`infra discover ... --file`) and **Ansible INI/YAML** files (`infra ansible`). Live background AWS/Azure/DigitalOcean API polling and external audit connectors (such as Vanta) remain **Planned** (`REQ-INFRA-001`..`004`).

---

## Supported Providers & Workflows

- **GUI:** Open **Discovery** from the sidebar. **Self-Hosted** reads switches and hypervisors, **Cloud Providers** manages saved inventory sources and shows their results on the same page, and **Ansible** exports the current vault inventory. The tabs sit to the right of the **Discovery** label in the shared page header. The active tab is underlined; use Left/Right to switch tabs when the tab strip has keyboard focus.
- In **Cloud Providers**, add an inventory source, then choose **Sync** to review results below the saved providers without switching tabs. Use **View results** to filter to one source, or **All providers** to clear the filter. Importing a result still takes an explicit click. **Open Infrastructure & Cloud Manager** opens this tab directly.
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


## Managed Discovery (experimental development branch)

Open **Discovery** above **Session Logs** and select **Self-Hosted**.
**Open Discovery** in the command palette opens the same tab. Choose Cisco CDP,
Standalone ESXi, vCenter, or Proxmox with the **Source type** segmented control.
Use Left/Right or Home/End when the control has focus. For CDP, enter one switch IP
and use the searchable **SSH identity** combo box to select a compatible vault
identity or choose **Create identity…**. VM import identities use the same picker. If the switch refuses an SSH
exec request, Shellumi retries once using a normal Cisco CLI session on the
same switch. It disables paging for that session only and runs the same CDP
read. Discovery reports host-key, authentication, algorithm, and channel
failures separately; it does not answer keyboard-interactive or MFA prompts.
Choose **Discover neighbors** to read the first switch’s CDP neighbors.
Enable **Multi-hop** in **Seed switch & SSH settings** to see a count of reported
neighbors waiting for review. Choose **Read neighbor** on the row you want to
read. A reported neighbor is not a trusted SSH endpoint. Each switch has its own SSH host key. For a first-use key,
compare the shown fingerprint with a trusted source, choose **Save verified
key**, and then choose **Read neighbor** again. Changed keys stay blocked.
No neighbors are contacted or trusted automatically.

For ESXi or vCenter use the HTTPS management origin and a scoped read-only
account. Proxmox requires a privilege-separated API token. Use the server's
certificate hostname and trust its certificate chain in the OS, including
your private CA if needed. For vCenter and standalone ESXi, enter the HTTPS origin and select
**Skip TLS verification once**, then **Read VM inventory without verification**.
This exception clears after each attempt or endpoint/provider change.
An intermediary could intercept the management password while verification is
off. Prefer installing the trusted CA. If VMware discovery fails, the error
identifies the API operation where the server rejected the request or returned
an unexpected response. You can report the operation without sharing credentials
or the raw response. Separately select or create the identities for VM SSH or RDP.
A missing or ambiguous guest IP needs manual selection in the preview. VMware
shows up to 128 reported address hints per VM, keeping the primary IP when
available. Use the scrollable IP picker for multiple hints, or enter another verified
address by hand. If the page or
object limit is reached, or the preview reaches its 1,024-row cap, use a
management account with narrower inventory permissions.
Reading inventory only makes a preview. In a large VM inventory, use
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
type. Cisco imports use the shared SSH identity from the source settings.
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

Choose **Discovery → Self-Hosted → JumpServer**. Enter the HTTPS origin,
your JumpServer username and password, and an organization UUID if needed.
Select **Sign in**, then enter the current authenticator code if JumpServer
requests one. Enter or paste all six digits into one masked field. A
display-only space groups the digits in threes. Shellumi obtains the API token itself; you do not
need to generate one. The **Use an API token instead** switch below the
connection fields supports Bearer and private tokens for deployments that
permit them.

Shellumi supports 3.10 LTS, 4.10 LTS and 5.x through REST v1. After sign-in
(including OTP when required), Shellumi checks the server's settings API for
the installed product version and starts inventory automatically if it finds
a supported release. Choose the installed release only if detection cannot
identify it. See the [JumpServer REST API guide](https://www.jumpserver.com/docs/developer-guide/rest-api)
for account and organization permissions. Password sign-in and authenticators
require verified HTTPS (install your private CA if needed). **Skip TLS
verification once** is available only for token-based inventory; it never
permits password retrieval.

The setup, credential review, and asset selection use the same compact
column. Authentication switches stay next to their labels. The review lists
scroll separately and keep the main action for each row in the same column.

1. Read inventory and review account usage. Repeat usernames can appear
   together as a hint, not a verified match. To verify actual credentials
   before choosing assets, select **Read and compare passwords**. Shellumi
   requests the passwords for discovered password accounts in this inventory
   over verified HTTPS, prompts for account-secret OTP if required, and
   excludes secrets the server does not release. It displays the matching groups
   and their assets, not the passwords. Compared passwords are discarded and
   nothing is imported by this action.
2. Choose assets and resolve each ambiguous protocol or account. SSH and RDP
   use the ports advertised by JumpServer. Shellumi does not probe or connect
   to assets during discovery. Hosts without an account can be imported with
   Ask when connecting.
3. Review the counts beside the destination group. **Import hosts with
   passwords** requests the selected password accounts over verified HTTPS
   and saves the results in the active vault. If prompted, enter the current
   account password confirmation code and choose **Verify code and import**.
   No rows are written if any requested password is unavailable. Use the
   account settings to supply a manual password or choose **Ask when
   connecting** for an exception. With TLS verification skipped, switch to
   verified HTTPS or make one of those choices for each affected account.
   **Group matching usernames and passwords** re-checks passwords supplied or
   authorized for the selected import and creates an inherited identity only
   for exact matches on the same connection protocol. A shared username or
   JumpServer account template alone does not prove that passwords match.
4. Name the destination group and import. Existing hosts are not overwritten.
   Passwords are encrypted in the active personal vault with the same storage
   as manually saved passwords. The login password, API token, OTP and temporary session are not saved.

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
