# Connection Engine & Authorization

[Docs Home](../README.md) / [Architecture](README.md) / Connection Engine

---

## Async Connection Authorization (`ConnectionOpRegistry`)

All asynchronous connection launches (SSH, SFTP, Mosh, Tunnels, RDP, VNC) are gated by `ConnectionOpRegistry` (`crates/shellumi-app/src/connection.rs`) to prevent stale async completions from mutating or connecting after context changes:

```mermaid
stateDiagram-v2
    [*] --> Pending: register_connection_op()
    Pending --> Consumed: authorize_and_consume_connection_op() [context matches]
    Pending --> Canceled: Vault switch / Lock / Host delete / Tab close / Window close
    Pending --> Superseded: Newer launch for same tab/target
```

Every operation captures `vault_id`, `vault_load_generation`, `host_id`, `host_revision`, `tab_id`, and `connection_generation`. Before launching a PTY or protocol worker, `authorize_and_consume_connection_op()` atomically validates all fields and transitions `Pending` → `Consumed` once.

---

## Shared Auth Resolution & Askpass (`resolve_protocol_auth`)

1. `shellumi_storage::desktop::resolve_protocol_auth` resolves credentials in priority order:
   - Fail closed if `host.auth_dependency_unresolved` is `true`.
   - Saved `host.identity_id` (validated against `ProtocolCapabilities::is_auth_method_compatible`).
   - Host-specific credentials (`host_secret_ref`, `host_key_path`, `host_passphrase_ref`), or fail closed if `local_credentials_required == true` with no local secret.
   - Explicit `auth_mode` (`ask` or `no_auth` where `caps.allows_no_auth`).
   - Group inheritance selects the nearest protocol-specific slot: Linux/SSH for SSH and Mosh, Windows/RDP for RDP. An unresolved group identity dependency fails closed. VNC does not consume either group slot.
   - Hosts saved without a username use the existing inherited-username marker rather than copying the identity’s username. An explicit RDP host username overrides the inherited one.
2. For SSH, SFTP, Tunnels, and Mosh, secrets are never passed on command lines. Instead, `crates/shellumi-app/src/askpass.rs` configures `SSH_ASKPASS` pointing to the `shellumi-app` executable with `SHELLUMI_ASKPASS_MODE=1`. Supported vault-backed login passwords use a short-lived credential handoff bound to the connection operation, not a Keychain host-password reference. Mosh (`build_mosh_terminal_command`) propagates askpass setup errors explicitly and aborts launch on failure.

## Saved SSH host-key verification

Direct saved SSH terminal connections run a bounded authentication-free OpenSSH preflight before handing off secrets. An in-window GPUI safety prompt is scoped to the endpoint and public fingerprint, with connection-operation state rechecked before approval and launch. The second probe matches the exact endpoint and fingerprint before replying. Modern OpenSSH receives the fingerprint, and an older OpenSSH that uses the exact first-contact yes/no format receives its expected affirmative response only after the same pin check. OpenSSH persists the key. A mismatch offers replacement only for a single literal record in the ordinary user known-host file. After explicit approval, the controller preserves unrelated bytes, verifies the same fingerprint in an isolated file using OpenSSH, and atomically installs that file only if the original remains unchanged. The distinct credential subprocess keeps strict known-host verification.


The helper classifies supported prompt layouts and reports only structured public fingerprints or an unsupported-prompt marker, never the full prompt. The controller checks that the reported fingerprint also matches OpenSSH’s handshake output. If verification or negotiation fails before login, a shared in-window alert does not depend on Windows TaskDialog availability. A diagnosed legacy-only transport offer can request one retry with locally supported compatibility options; approval does not persist the preference and does not bypass host-key checks. Configured jump/proxy routes are not replaced with direct probes.

## Background SSH forwarding

Core tracks one runtime entry per saved rule and vault in the owning window, fences stale launch completions, and gates a vault change on worker shutdown. A separate worker owns SSH; it reads a single lifetime pipe, and closes the private Unix SSH process group when that pipe closes. Windows puts the worker in a kill-on-close Job Object before permitting SSH startup. A private Unix control socket acknowledges each forward. Windows retains an explicit unconfirmed state rather than deriving readiness from process presence or stderr. Worker events are fixed codes; only classified errors reach the GPUI Inspector and application lifecycle log. Rules remain vault data, but worker state, pipe handles and logs never sync.

## On-premises host discovery (development branch)

Discovery has two distinct stages: collect a read-only inventory into a
preview, then explicitly import the selected host profiles. The preview holds
no secrets and does not connect to candidate addresses. Import uses the active
vault, validates protocol-compatible identity references, and creates the
group hierarchy and selected hosts in one transaction. It must not overwrite
an existing manually edited host or silently move a host between groups on
subsequent discoveries. The development branch exposes the providers through a GPUI Discovery tab; native live-provider acceptance is pending.

- **Cisco CDP:** Start from one explicitly chosen, trusted SSH switch and run
  only the fixed read-only CDP detail command. CDP capabilities and management
  and interface/entry addresses are hints, not proof of device ownership. Keep both
  address sets visible; leave the address blank when none is usable and require
  a selection when ambiguous. For multi-hop discovery, present each next set
  of neighbors for explicit selection before any login; reuse only the
  selected same-vault SSH identity and never send it to an unverified SSH
  host key. Review one layer at a time; scope and run identity fence results.
  Deduplicate reviewed addresses, bound total addresses (512 including the seed)
  and retained inventory, allow stopping between reads, and never scan IP ranges. Group members inherit the selected SSH
  identity. [Cisco command reference](https://www.cisco.com/c/en/us/td/docs/ios-xml/ios/cdp/command/cdp-cr-book/cdp-cr-a1.html).
- **Standalone ESXi / vCenter:** Use the read-only vSphere Web Services inventory
  API at the user-entered HTTPS endpoint. Verify HostAgent versus VirtualCenter.
  Support ordinary and session-qualified container-view references as returned
  by vSphere. Report failed response stages without logging payloads or session
  identifiers. Request up to 50 objects per PropertyCollector page while bounding
  each response (2 MiB, 100,000 XML nodes) and each inventory (200 pages, 5,000
  objects, 40 seconds). Cap each guest's address hints at 128, retaining the
  reported primary address when valid; excess guest addresses do not abort
  inventory. For vCenter, omit external and embedded vCLS agents using
  `config.managedBy` with a narrow generated-name fallback when management
  metadata is missing. Join each VM's runtime host reference to a subgroup. VMs with no
  visible host go under an Unassigned subgroup. Identify each VM independently
  of its current host and address. Re-importing a VM after a host and address
  change must preview the proposed move and endpoint update without duplicating
  the profile or changing it without consent. Exclude templates and treat IP
  data without running VMware Tools as unavailable. [VMware inventory API](https://developer.broadcom.com/xapis/vsphere-web-services-api/latest/vim.ServiceInstance.html)
  and [guest metadata](https://developer.broadcom.com/xapis/vsphere-web-services-api/latest/vim.vm.GuestInfo.html).
- **Proxmox VE:** Read scoped QEMU VM inventory from the explicit HTTPS API
  endpoint. Accept a privilege-separated API token or exchange a realm-qualified
  username and password for a temporary PVE session ticket. For modern TOTP
  challenges, keep only the short-lived signed challenge and its original
  client; verification sends the code without the password. No API token
  is created. Use VM.Audit and the guest-agent inventory permission
  (VM.GuestAgent.Audit on VE 9; VM.Monitor on VE 8). Do not
  run commands via the agent. Guest addresses may be missing, inaccessible or
  ambiguous, in which case the user may enter or choose an address in the
  preview. VM migration between nodes must not create a duplicate profile.
  [Proxmox API](https://pve.proxmox.com/wiki/Proxmox_VE_API) and
  [guest-agent permissions](https://github.com/proxmox/qemu-server/blob/master/src/PVE/API2/Qemu/Agent.pm#L76-L79).

- **JumpServer:** Password login posts to the documented v1 authentication
  endpoint over verified HTTPS. A server-reported authenticator challenge
  uses its same-origin temporary session, then exchanges that session for
  the bearer token without resending the password. The temporary sign-in
  cookie is not reused for account-secret confirmation. After authorized
  sign-in, read the product version from public interface settings, the
  client compatibility endpoint's core version, authenticated settings,
  or an explicit JumpServer health version field. Anonymous probes send no credentials, and the authenticated probe
  requires trusted TLS. If unavailable, let the user choose a supported
  release line; never infer it from the REST namespace. The 3.10 LTS, 4.10
  LTS, and 5.x adapters use the v1 asset and
  account metadata lists on the operator's
  explicit HTTPS origin, capped at 10,000 records per collection. Never follow
  response pagination URLs. Trace uses fixed resource labels, HTTP status,
  pagination counts and structural decode locations; never log raw endpoint
  URLs, error strings from the HTTP client, response bodies, or credentials.
  Coalesce matching asset and account rows by UUID before linking them.
  Exclude all versions of a conflicting UUID; accounts associated with an
  excluded asset cannot be imported. Log aggregate duplicate counts only.
  Preserve advertised SSH/RDP ports. Account IDs or
  matching template references drive usage review; only exact matching password
  values can share a group identity. Automatic grouping reuses one identity
  per protocol for matching usernames and passwords across selected assets,
  and creates no grouping key from secret bytes. An explicit read-only
  comparison reviews authorized password accounts within the current inventory
  and returns only account/asset grouping metadata, never raw values. Import
  independently requests passwords only for selected accounts on explicit
  opt-in. Both honor JumpServer's OTP challenge with
  its same-origin confirmation session. Commit the groups, hosts, and sealed
  password records together. Scope import IDs to the origin, organization, and
  asset ID. Reimport adds new profiles and never overwrites existing ones.

Hypervisor HTTPS verifies the management certificate and hostname by default,
supports OS-trusted private CAs, and does not follow redirects. Only the
Proxmox and VMware Discovery forms (vCenter and standalone ESXi) can request a one-attempt certificate exception for
the exact reviewed origin; the client still uses direct HTTPS, but the
server identity is not verified. VMware pins SOAP requests to HTTP/1.1 on
the attempt's client. Transport diagnostics distinguish connection failures
from timeouts and report consumed exceptions without exposing request data.
Keep management passwords or tokens separate from guest
identities. The source credentials are operation-scoped and never written to
the generated group. The group uses only the chosen SSH and/or Windows (RDP)
identity, selected from the same vault or created in place; vCenter subgroups
inherit those choices. The desktop import offers RDP for known Windows guests,
SSH for recognized non-Windows guests, and both for guests without known OS
metadata. This is a choice of profile type, not proof that a service is
enabled; Discovery never probes the guest.

Discovery maps Cisco platform and version fields, VMware guest metadata and
configured guest types, and available Proxmox guest-agent OS metadata to
allowlisted bundled icons. Proxmox reads its OS metadata through the same
bounded management API session. Host labels are not used to infer an OS.
New imports carry a separate advisory hint in the existing protocol config;
it does not override manual artwork or modify an existing import.

The CDP decoder also supports offline fixtures and rejects paged or
unrecognized text. The desktop path issues one bounded read-only SSH exec to
a switch whose host key is already trusted. If OpenSSH explicitly reports
that exec is unavailable, it tries one fixed session-only Cisco CLI script
on that same switch. An unknown key can trigger one credential-free review for
that same IP, not a CDP retry. Saving an independently verified fingerprint
requires explicit approval, and a separate read still verifies the saved key.
Manual reads block changed keys; with Multi-hop enabled, eligible replacements
use the same individually confirmed, revalidated known-hosts transaction as
normal SSH. Bulk selection never selects changed keys. Raw diagnostics are
never logged. Discovery runs no guest
SSH/RDP service checks. Live import is currently limited to an unlocked
vault without active cloud synchronization. Unchanged re-imports do not
duplicate profiles; changed imports stop with a conflict instead of
overwriting manual settings. Synthetic fixtures cover the parser, provider
responses, and vault transaction. Live provider installations are not tested.

The desktop Discovery preview uses a virtualized GPUI list with stable source
row indices, so scrolling an inventory doesn't lay out offscreen VM controls.
Search, address filters, and multi-address navigation operate over the current
vault-scoped preview without contacting the guests.


### Cisco SSH resource probes

A visible, saved, direct SSH pane with a Cisco logo hint and separate monitoring
enabled uses its own persistent, host-key-verified CLI connection. The hint
only selects the Cisco probe path, not the OS. A fixed `show version` report
selects IOS, IOS XE, or NX-OS; replayed reports never become command text.
Only constant read-only commands enter the dedicated CLI. Shellumi waits for the
CLI prompt after each command and reuses the connection for later polls. The foreground
PTY, command history, and recording never receive this input or output. Vault
or pane changes cancel the probe; an unsupported dialect stops collection.
The probe uses the same trust and approved authentication policy as the existing
separate SSH monitor and does not send SNMP requests.

IOS XE uses the compact interface-counter table and the control-processor
platform memory summary, rather than walking the IOS memory pools. The RAM
reading totals the route processors reported in the stack memory table. CPU
and network are collected first: a stalled optional memory probe is interrupted
on the isolated child, skipped for that monitor, and does not discard those
readings. An unsuccessful prompt recovery replaces only the background SSH
child on a later poll. The reader retains only
recognized report lines, discards unrelated lines as they arrive, and enforces
separate wire, line, retained-output, and command-time limits. Limit diagnostics
identify the fixed command and byte counts without storing remote output.

A complete Cisco report with no recognized counters keeps the dedicated
channel open for a later retry. An incomplete or oversized frame drops only
the background child; neither path closes the foreground PTY. The switch
can still close its own foreground session independently.


### Terminal snippet targeting

The desktop terminal panel matches package OS and shell metadata against its selected pane. Local profile classification uses the executable actually launched. Saved host OS hints and the existing Cisco monitoring dialect are advisory; exact monitor results take precedence over artwork. Optional prompt hooks report allowlisted shell names via `OSC 133;A;shell=…`, and a generic prompt clears the previous hook report. This targeting neither sends input nor opens a network connection. The per-pane OS/shell override and All packages toggle affect only display; they do not authorize or execute commands.

Desktop SFTP authorizes operations against the last successfully loaded vault
generation. A host inventory refresh revokes the previous SFTP generation before
loading; a successful, current result installs the replacement scope. The
handshake classifies bounded OpenSSH diagnostic input before discarding it,
and reports only an application-defined category.

SFTP pane close releases the endpoint's browse session off the UI thread.
Closing a pane invalidates its browse token before removing it from the pool,
so a late initial connection cannot republish it. Queued, running, or paused
jobs retain only their referenced endpoints until they settle; closing a
browse pane does not revoke the vault or cancel background transfer jobs.
