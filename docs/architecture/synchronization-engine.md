# Synchronization Engine

[Docs Home](../README.md) / [Architecture](README.md) / Synchronization Engine

---

Shellumi's synchronization layer spans `shellumi-core::{sync, server}` and `shellumi-storage::{lib, server_sync}`:

- **Local Outbox (`vault_mutations`):** `HostStore` writes `vault_mutations` records inside the same SQLite transaction for **host** and **identity** mutations (`save_host_with_identity_and_journal_tx_inner`, `delete_host_with_journal_tx`, `delete_identity_with_journal_tx`). Other entities (groups, snippets, tunnels, workspaces) do not all share this transactional `vault_mutations` outbox write path.
- **Google Drive Engine:** Uses `GoogleDriveSyncClient` over `SystemHttpTransport` (`curl` stdin transport) with immutable create-only snapshots (`files.generateIds` + read-back verification) and an HMAC-SHA-256 authenticated `cloud_state` DAG.
- **Shellumi Server Engine:** Uses `ServerSyncClient` with Ed25519-signed Compare-And-Swap (CAS) mutation commits, cursor-paginated delta feeds, HTTP 410 snapshot recovery, and per-vault WebSocket notifications (`/api/v1/events/ws`).
- **Portable Auth Boundary:** `SyncHostPayload` carries allowlisted `PortableProtocolSettings` and strips device-local credential references/paths (`host_secret_ref`, `host_passphrase_ref`, `host_key_path`) on incremental sync. See [Object Identifiers](../synchronization/object-identifiers.md).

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
