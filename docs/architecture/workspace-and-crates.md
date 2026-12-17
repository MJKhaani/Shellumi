# Workspace and Crates

[Docs Home](../README.md) / [Architecture](README.md) / Workspace and Crates

---

Shellumi is organized as an **9-crate Cargo workspace** (Rust 2021 edition, `resolver = "2"`), with a strict separation between UI-independent domain/protocol crates and the GPUI desktop application.

```mermaid
flowchart TD
    App["shellumi-app (GPUI 0.2.2 Desktop UI)"] --> Storage["shellumi-storage (Turso Async DB)"]
    App --> UI["shellumi-ui (Shared GPUI Presentation)"]
    App --> Core["shellumi-core (Domain, Crypto, Sync, Validation)"]
    App --> Term["shellumi-terminal (VT/ANSI + PTY)"]
    App --> RD["shellumi-remote-desktop (Session & Framebuffer)"]
    App --> VNC["shellumi-vnc (Native RFB)"]
    App --> RDP["shellumi-rdp (IronRDP)"]
    CLI["shellumi-cli (Headless CLI & Doctor)"] --> Storage
    CLI --> Core
    CLI --> Term
    Storage --> Core
    VNC --> RD
    RDP --> RD
```

## Crate Responsibilities

| Crate | Responsibilities | UI Dependency |
| :--- | :--- | :--- |
| **`shellumi-core`** | Domain models, `SshDestination`, `ProtocolCapabilities`, Argon2id/AES-256-GCM/X25519/Ed25519 crypto, `VaultCredentialStore` & OS backends, `sync` & `server` clients, `logging` | None |
| **`shellumi-terminal`** | VT/ANSI terminal emulator, OSC/scrollback handling, Asciicast v2 recording, cross-platform PTY (`portable-pty` / ConPTY) | None |
| **`shellumi-storage`** | Async Turso local encrypted databases (`vaults/*.db`), Schema 32 migrations, `MigrationEngine`, `vault_mutations`, `credential_operations`, `desktop::resolve_protocol_auth` | None |
| **`shellumi-remote-desktop`** | Protocol-neutral `SessionCommand`, `SessionEvent`, `FramebufferSnapshot`, `PanState`, `ReconnectPolicy` | None |
| **`shellumi-vnc`** | Native pure-Rust RFB 3.3/3.7/3.8 client, VncAuth DES, Raw/CopyRect/DesktopSize/Hextile/ZRLE/Tight decoders, clipboard | None |
| **`shellumi-rdp`** | Embedded `IronRDP` client, TLS TOFU pinning, `MS-RDPEDISP`, `CLIPRDR`, `RDPSND` (`cpal`), `RDPDR`, `MS-RDPEAI` | None |
| **`shellumi-cli`** | Headless host/identity/vault/sftp/snippet/team/infra CLI, `doctor`, `bench`, `keygen` | None |
| **`shellumi-ui`** | Shared theme, controls, inspector shell and pure geometry; no domain or application dependencies | GPUI `0.2.2` |
| **`shellumi-app`** | GPUI `0.2.2` desktop application, Unified Inspector, `ConnectionOpRegistry`, `RdAutoResizeState`, SFTP browser, Askpass mode | GPUI `0.2.2` |

> [!NOTE]
> `Cargo.toml` also patches `xattr` via `vendor/xattr` (excluded from workspace members) for offline/reproducible builds.

Use the shared segmented control for a small, mutually exclusive set of
choices. Use `Standard` for page forms and `Compact` for dense inspector
layouts (24 px high, with smaller text and padding). The app owns selection,
focus wiring, and side effects; `shellumi-ui` provides styling and a shared
keyboard navigation helper. Use a combo box instead for long or searchable
lists.

The [shared motion module](../development/gpui-animation.md) owns timings,
easing, selection accents and switch travel. App renderers choose the transition
identity and pass the device preference. Settings and Discovery animate their
content separately from the surrounding navigation. The shell reserves final
layout space for incoming inspectors and dialogs. Live session canvases are
excluded from route entrances.

The unified Inspector scopes compact density to its own rendering subtree.
Shared button, field, and combo metrics retain their standard size outside
that scope. Disclosures and compact segmented controls do not change draft
authorization, storage, or inspector navigation semantics.

The dock applies the measured Inspector width to the outer workspace flex
item, so Host and other inventory content retains the remaining width. The
shared Inspector shell keeps the header and footer outside its scrollable
form. Saved-record actions live in the footer, with destructive actions
isolated at the left. Standard action buttons inherit themed foreground
colors and use embedded Shellumi vector artwork, independent of installed fonts;
entity and operating-system icons still use the Shellumi icon pack.

## Live cloud inventory

The asynchronous `shellumi-core::infrastructure::cloud_discovery::discover_cloud`
entry point returns in-memory inventory only. AWS uses signed EC2 DescribeInstances
in one region (`ec2:DescribeInstances`), including temporary AWS STS session
credentials. Azure uses an ARM bearer token or exchanges Microsoft Entra
service-principal credentials for one. It reads a single subscription's virtual
machines and joins reported network interface and public IP resource IDs
(`Microsoft.Compute/virtualMachines/read`,
`Microsoft.Network/networkInterfaces/read`,
`Microsoft.Network/publicIPAddresses/read`). DigitalOcean reads the Droplet
list with a scoped `droplet:read` token.

The service rejects incomplete pagination and limits each snapshot to 1,024
instances, 64 pages and 32 MiB per list, with a 90-second overall deadline.
It preserves unknown OS, missing IPs and provider-reported state without
inventing endpoints or probing guests. Azure only returns power state when
the VM list provides it; network inventory is limited to Azure public cloud
resources visible in the requested subscription. Discovery does not import,
persist credentials, or start scheduled jobs. GPUI clears the credential
inputs when it starts a read, scopes the preview to the active vault, and
passes only reviewed profile data to the existing atomic import transaction.
The CLI remains file-based.

References: [AWS DescribeInstances](https://docs.aws.amazon.com/AWSEC2/latest/APIReference/API_DescribeInstances.html),
[Azure Virtual Machines List All](https://learn.microsoft.com/en-us/rest/api/compute/virtual-machines/list-all),
[DigitalOcean Droplets](https://docs.digitalocean.com/reference/api/reference/droplets/).
