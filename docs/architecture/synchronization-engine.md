# Synchronization Engine

[Docs Home](../README.md) / [Architecture](README.md) / Synchronization Engine

---

Shellumi's synchronization layer spans `shellumi-core::{sync, server}` and `shellumi-storage::{lib, server_sync}`:

- **Local Outbox (`vault_mutations`):** `HostStore` writes `vault_mutations` records inside the same SQLite transaction for **host** and **identity** mutations (`save_host_with_identity_and_journal_tx_inner`, `delete_host_with_journal_tx`, `delete_identity_with_journal_tx`). Other entities (groups, snippets, tunnels, workspaces) do not all share this transactional `vault_mutations` outbox write path.
- **Google Drive Engine:** Uses `GoogleDriveSyncClient` over `SystemHttpTransport` (`curl` stdin transport) with immutable create-only snapshots (`files.generateIds` + read-back verification) and an HMAC-SHA-256 authenticated `cloud_state` DAG.
- **Shellumi Server Engine:** Uses `ServerSyncClient` with Ed25519-signed Compare-And-Swap (CAS) mutation commits, cursor-paginated delta feeds, HTTP 410 snapshot recovery, and per-vault WebSocket notifications (`/api/v1/events/ws`).
- **Portable Auth Boundary:** `SyncHostPayload` carries allowlisted `PortableProtocolSettings` and strips device-local credential references/paths (`host_secret_ref`, `host_passphrase_ref`, `host_key_path`) on incremental sync. See [Object Identifiers](../synchronization/object-identifiers.md).

## Server vault record contracts

The v1 HTTP transport can advertise a separate per-vault record-format fence. Legacy vault metadata omits the format, and legacy callers send no format header. The client only requests a stable-group vault after an explicit choice and a matching server capability, and rejects a response that does not confirm the selection. Format-aware commit, change-feed and snapshot calls bind the header to the selected vault and require an authenticated registered device. A format mismatch is not a retryable revision conflict. The existing legacy synchronization engine refuses fenced vaults without dropping pending edits; this transport scaffolding alone does not turn on extended group synchronization.

Vault-owned credentials deliberately shared through Shellumi Server are intended for authorized members of that vault, whereas credentials retained in a personal backup use its own recovery key. Neither capability negotiation nor a new group record format copies an OS Keychain entry or changes the vault membership.
The Desktop stable Server group codec binds each `group_graph_v1` record to the remote vault UUID, current epoch, entity type and immutable group UUID. Its transaction adapter resolves both credential roles against this vault and refuses to delete a group with a surviving child or host. The bounded group-only pull primitive verifies every fenced page before advancing its checkpoint in the cache transaction; it refuses unknown entities and does not substitute a snapshot across a history gap. The live Server engine still rejects fenced vaults until host membership and identity records, pending changes, and cursor updates are committed with the same graph transaction. This is not a migration path for legacy vaults.

## Transaction & Reconciliation Boundaries

1. **Atomic Local Host + Identity Creation:** `HostStore::save_host_with_identity_and_journal_tx_inner()` serializes `SyncIdentityPayload` and `SyncHostPayload` *inside* the SQLite transaction after local IDs are resolved, alongside the `vault_mutations` outbox record.
2. **Credential Operation Journal:** Local credential writes and deletions stage and commit entries in `credential_operations` (`Planned` → `Staged` → `Committed` → `Completed` / `RetryPending`) so interrupted OS Keychain updates can be reconciled on startup.
3. **Incoming Identity Persistence vs. Dependency Reconciliation:** In `server_sync::apply_change_item()`, persisting an incoming identity and reconciling dependent `hosts` (`auth_dependency_unresolved`) or `groups` execute through **separate database statements** rather than a single cross-entity atomic transaction.
4. **Outstanding Atomicity & Recovery Limitations:** See [Known Issues](../project/known-issues.md) for [`SYNC-001`](../project/known-issues.md#sync-001--schema-32-migration-generates-synchronization-identifiers-from-local-row-ids) through [`SYNC-006`](../project/known-issues.md#sync-006--google-drive-defaults-to-the-shared-installation-identifier-desktop-app), including `SYNC-005` (incoming credential invalidation bypassing `credential_operations` cleanup).

## Extended group compatibility boundary

Schema 33 stores parent links and separate SSH and Windows identity IDs scoped to a vault; schema 34 adds durable per-vault group UUIDs. The storage graph exporter and transactional merge resolve stable identity references without trusting foreign numeric IDs and preserve rename identity. The existing portable group payload cannot represent the complete hierarchy and safely remap both identities on another device. Portable import/export and enabling Drive consent for an incompatible vault therefore fail closed. Do not remove these checks before a versioned format, stable identity resolution, deletion/reparenting semantics and mixed-version safeguards have been verified. See [Known Issues](../project/known-issues.md#group-002--extended-group-portability-open).

The group-only Server pull can obtain authority through live registry, device, membership and current-epoch checks before reading the fenced feed. The Desktop sync UI still does not use the group-only adapter: host and identity transactions, old-epoch payload handling, and the new outbox must work together before enabling general sync.

A separate fenced-inventory staging path recognizes typed, revision-bound host and Password identity records alongside stable groups. It authenticates the currently enrolled device and vault key, validates all links after a bounded contiguous delta, and commits encrypted winners and the cursor in one SQLite transaction. A dangling deletion cannot advance the cursor. Applying related deletions together replaces cached credential ciphertext with tombstones. This isolated staging cache does not mix with legacy rows or enable live connection dispatch; cross-epoch history, projections into the inventory views and authenticated editing/outbox remain separate.

The fenced Server remote-desktop projection is read-only and carries no password. An RDP selection may use its explicit Password identity or inherit the nearest Windows Password identity through nested groups, but must match the resolved username. The connection worker contract verifies current enrollment, role and exact authenticated Server head before issuing a short-lived, one-use password grant bound to the selected protocol, machine, port, account and domain. A newer Server head, tombstone, account change, or different vault requires a new selection. GPUI exposes the preview in Synchronization settings; writer/outbox, key rotation and SSH dispatch remain disabled.

The shared RDP draft connects the selected preview row to the native session worker with per-tab cancellation. It consumes a current endpoint-bound grant and uses the OS trust store and CredSSP/NLA on the actual socket. The narrow vendored IronRDP TLS 0.2.2 adapter adds a task-local, one-upgrade verification scope; the unmodified legacy route does not use this shared-vault grant. No writer/outbox, live Server acceptance or migration of existing vaults is provided.

Explicit Desktop owner setup requires the stable-group, head-CAS and team-key
bootstrap capabilities before sending the create request. The local encrypted
vault database journals the exact Server installation, remote UUID, account
and connection before enrolling. Once that device is verified, the worker
journals the device-signed self-wrap before POST. A lost reply only reconciles
the same request against a device-scoped readback; it cannot regenerate a wrap.
The successful journal prevents the legacy editors from writing to the cache.
The fenced editor reads an authenticated snapshot under the current vault role
and applies a typed edit to an isolated in-memory candidate graph. It validates
references and endpoint-scoped credential rules before persisting an encrypted
signed batch with exact head, epoch, device and revision. The writer verifies
the acknowledgement and matching change-feed record before retiring the durable
batch; an authenticated competing change requires refresh and reapplication.
The GUI sees metadata only and masked, newly typed password input.
