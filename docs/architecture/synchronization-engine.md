# Synchronization Engine

[Docs Home](../README.md) / [Architecture](README.md) / Synchronization Engine

---

Shellumi's synchronization layer spans `shellumi-core::{sync, server}` and `shellumi-storage::{lib, server_sync}`:

- **Local Outbox (`vault_mutations`):** `HostStore` writes `vault_mutations` records inside the same SQLite transaction for **host** and **identity** mutations (`save_host_with_identity_and_journal_tx_inner`, `delete_host_with_journal_tx`, `delete_identity_with_journal_tx`). Other entities (groups, snippets, tunnels, workspaces) do not all share this transactional `vault_mutations` outbox write path.
- **Google Drive Engine:** Uses `GoogleDriveSyncClient` over `SystemHttpTransport` (`curl` stdin transport) with immutable create-only snapshots (`files.generateIds` + read-back verification) and an HMAC-SHA-256 authenticated `cloud_state` DAG.
- **Shellumi Server Engine:** Uses `ServerSyncClient` with Ed25519-signed Compare-And-Swap (CAS) mutation commits, cursor-paginated delta feeds, HTTP 410 snapshot recovery, and per-vault WebSocket notifications (`/api/v1/events/ws`).
- **Portable Auth Boundary:** `SyncHostPayload` carries allowlisted `PortableProtocolSettings` and strips device-local credential references/paths (`host_secret_ref`, `host_passphrase_ref`, `host_key_path`) on incremental sync. See [Object Identifiers](../synchronization/object-identifiers.md).

One authenticated encrypted revision stream covers each opted-in personal vault, including supported inventory and saved login passwords. This is one sync consent, not a separate password upgrade. Server-bound vaults publish only via the bound server.

## Snippet package records

Vault database schema 39 adds a separate vault-scoped package table. The upgrade is additive and uses the existing transactional schema guard and integrity check. It does not delete or reinterpret existing snippets or user tags. The immutable package name is the vault-scoped key, and the existing reserved membership marker keeps snippets linked independently of their visible tags.

Encrypted personal-vault snapshots store package compatibility as a separate authenticated `snippet_package` record. This keeps empty packages intact after backup and restore. A package rename updates its record and member tags in one vault transaction, retaining snippet IDs and startup references. Upgrade other devices before opening a Drive snapshot containing these records: older clients do not recognize this entity type. Portable JSON transfers use version 2 for OS and shell compatibility, accept legacy version 1 files, and do not carry device-local execution targets or declared secret defaults. Typed package metadata is not yet included in Shellumi Server item synchronization.

## Server vault record contracts

The v1 HTTP transport can advertise a separate per-vault record-format fence. Legacy vault metadata omits the format, and legacy callers send no format header. The client only requests a stable-group vault after an explicit choice and a matching server capability, and rejects a response that does not confirm the selection. Format-aware commit, change-feed and snapshot calls bind the header to the selected vault and require an authenticated registered device. A format mismatch is not a retryable revision conflict. The existing legacy synchronization engine refuses fenced vaults without dropping pending edits; this transport scaffolding alone does not turn on extended group synchronization.

Vault-owned credentials deliberately shared through Shellumi Server are intended for authorized members of that vault, whereas credentials retained in a personal backup use its own recovery key. Neither capability negotiation nor a new group record format copies an OS Keychain entry or changes the vault membership.
The Desktop stable Server group codec binds each `group_graph_v1` record to the remote vault UUID, current epoch, entity type and immutable group UUID. Its transaction adapter resolves both credential roles against this vault and refuses to delete a group with a surviving child or host. The bounded group-only pull primitive verifies every fenced page before advancing its checkpoint in the cache transaction; it refuses unknown entities and does not substitute a snapshot across a history gap. The live Server engine still rejects fenced vaults until host membership and identity records, pending changes, and cursor updates are committed with the same graph transaction. This is not a migration path for legacy vaults.

## Transaction & Reconciliation Boundaries

1. **Atomic Local Host + Identity Creation:** `HostStore::save_host_with_identity_and_journal_tx_inner()` serializes `SyncIdentityPayload` and `SyncHostPayload` *inside* the SQLite transaction after local IDs are resolved, alongside the `vault_mutations` outbox record.
2. **Credential Operation Journal:** Local credential writes and deletions stage and commit entries in `credential_operations` (`Planned` → `Staged` → `Committed` → `Completed` / `RetryPending`) so interrupted OS Keychain updates can be reconciled on startup.
3. **Incoming Identity Persistence vs. Dependency Reconciliation:** In `server_sync::apply_change_item()`, persisting an incoming identity and reconciling dependent `hosts` (`auth_dependency_unresolved`) or `groups` execute through **separate database statements** rather than a single cross-entity atomic transaction.
4. **Outstanding Atomicity & Recovery Limitations:** See [Known Issues](../project/known-issues.md) for [`SYNC-001`](../project/known-issues.md#sync-001--schema-32-migration-generates-synchronization-identifiers-from-local-row-ids) through [`SYNC-006`](../project/known-issues.md#sync-006--google-drive-defaults-to-the-shared-installation-identifier-desktop-app), including `SYNC-005` (incoming credential invalidation bypassing `credential_operations` cleanup).

## Drive publication boundary

The Drive state format is checked separately from the signed revision-node version. Current clients still only emit and accept the deployed formats; an unknown cloud state cannot pass a read, restore, or upload. The sync planner verifies the exact signed candidate before requesting a file ID. A future inventory validator can reject that candidate at this read-only boundary; it must not mutate the local vault. Sync authenticates the current Drive heads again after validation and stops if they changed. This is not compare-and-swap: if another writer publishes after the last check, the create-only append and readback leave both snapshots intact for reconciliation.

## Extended group compatibility boundary

Schema 33 stores parent links and separate SSH and Windows identity IDs scoped to a vault; schema 34 adds durable per-vault group UUIDs. The storage graph exporter and transactional merge resolve stable identity references without trusting foreign numeric IDs and preserve rename identity. The existing portable group payload cannot represent the complete hierarchy and safely remap both identities on another device. Portable import/export and enabling Drive consent for an incompatible vault therefore fail closed. The Drive orchestrator also rejects unknown snapshot schema versions and authenticated extended group payloads in a flat snapshot before requesting a publication ID or uploading. The same read boundary applies to wizard restore and file-snapshot reconciliation. The Drive v3 inventory reader now validates an authenticated outer state v2 publication as a standalone codec: canonical UUID record IDs, exact vault/type/object ciphertext scope, live/deleted conflicts, both identity roles, and host links to live group UUIDs. A detached SQL fixture exercises applying validated groups and memberships into two receivers with different local IDs, including rollback and child-first tombstones. Live Drive export, restore, and consent still reject v3; this fixture is not live sync. Existing flat replicas still need a proven authenticated ID mapping, accepted-head migration, and opaque legacy-client compatibility check before activation.

Do not remove these checks before a versioned format, stable identity resolution, deletion/reparenting semantics and mixed-version safeguards have been verified. The smallest Drive increment is a versioned authenticated publication that deployed older clients reject before upload, plus a transactional merged-inventory preflight for group identity, parent, host membership, and tombstone links. Group IDs and the current graph reconciler can be reused for those checks; local-only backup cannot substitute for cloud reconciliation. Shellumi Server separately needs a negotiated per-vault capability and a compatible changeset path. See [Known Issues](../project/known-issues.md#group-002--extended-group-portability-open).

### Staged personal Drive recovery

The draft recovery adapter prepares a signed v3 first-publication candidate for the encrypted, unsynced default personal vault. It wraps the original vault DEK and binds the encrypted credential inventory to the entire publication. The independently encrypted v3 group, host and identity links must agree with the inventory before restore plays any part. The read path uses the appData listing and download endpoints; it requires an independently supplied exact trusted publication ID, a single root, and a complete listing. It rejects mixed histories, tombstones and unknown record types instead of attempting a merge. Ordinary sync publication and ordinary wizard restore still reject the staged format.

An integration fixture seeds simulated Drive, reads through the real transport adapter, unwraps the original key, and restores into a fresh matching database. The supported secret types are direct RDP/VNC passwords and saved Password identities. Restore rebinds the latter to a fresh vault-scoped credential reference for existing clients. External keys and inaccessible secret references are rejected. The staged adapter does not provide a deployed backup writer, user-facing restore, key rotation, accepted-head migration, or crash atomicity across the database and OS credential store.

The desktop credential-backup flow explicitly publishes that encrypted inventory under a separate `shellumi_recovery_v3_<publication-id>.json` name in appData. Legacy sync and vault discovery ignore these files. Settings returns the authenticated publication ID after reading back the immutable upload; onboarding restores only the named backup and never gains authority to reconcile or publish ordinary Drive revisions. The source registry and encryption key are checked before publication. The fresh destination is staged, checkpointed and installed without replacing an existing database or manifest. The DB and manifest are separate files; a process crash during installation still requires interrupted-setup recovery. This path does not continuously synchronize password records or convert existing revision histories.

Credential-backup links preserve canonical UUIDs. For locally generated 256-bit host/identity IDs the link projection uses a deterministic, vault- and entity-scoped UUID. The encrypted inventory retains the exact original IDs for credential binding and restore; neither SQLite nor ordinary Drive history is rewritten.

### Shared Shellumi Server inventory

A separate fenced-inventory staging path recognizes typed, revision-bound host and Password identity records alongside stable groups. It authenticates the currently enrolled device and vault key, validates all links after a bounded contiguous delta, and commits encrypted winners and the cursor in one SQLite transaction. A dangling deletion cannot advance the cursor. Applying related deletions together replaces cached credential ciphertext with tombstones. The isolated staging cache does not mix with legacy rows. Cross-epoch history is not supported.

The fenced Server remote-desktop projection is read-only and carries no password. An RDP selection may use its explicit Password identity or inherit the nearest Windows Password identity through nested groups, but must match the resolved username. The connection worker contract verifies current enrollment, role and exact authenticated Server head before issuing a short-lived, one-use password grant bound to the selected protocol, machine, port, account and domain. A newer Server head, tombstone, account change, or different vault requires a new selection. GPUI exposes the preview and separate typed editor in Synchronization settings. Key rotation and shared SSH dispatch remain disabled.

The shared RDP draft connects the selected preview row to the native session worker with per-tab cancellation. It consumes a current endpoint-bound grant and uses the OS trust store and CredSSP/NLA on the actual socket. The narrow vendored IronRDP TLS 0.2.2 adapter adds a task-local, one-upgrade verification scope; the unmodified legacy route does not use this shared-vault grant. Live Server acceptance and migration of existing vaults have not been verified.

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

### Setup restore before creation

The primary wizard checks Drive before it creates the local default vault. Normal default vault restores keep their selected cloud lineage. New default vaults use a random lineage in the portable manifest to route Drive files independently of legacy `legacy-local` filenames; the local vault ID and encrypted record scope are unchanged. A backup's preview is not trust evidence: decrypt and authenticate its snapshot selected by its Drive lineage. A staged database is imported under the current storage schema, checkpointed, reopened with the recovery key, and installed without overwriting existing paths. Older supported snapshots are upgraded only after installation, via the authenticated append-only sync path fenced to the restored parents. Upload failure does not roll back an installed local vault. No Drive update or delete is performed.

### Vault SSH key snapshots

Authenticated Drive schema 5 carries the existing encrypted SSH key envelope in the owning identity record. The stable identity UUID, vault, and fingerprint are authenticated before installing it; the receiver never restores a file path or original passphrase. Schema 4 (passwords only) remains readable, but once a device accepts v5 it cannot publish or apply an older format. Immutable historical copies are not deleted.
