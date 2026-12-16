# Storage and Database Architecture

[Docs Home](../README.md) / [Architecture](README.md) / Storage and Database

---

Shellumi uses local async **Turso** (`turso`) SQLite databases with experimental AES-256-GCM page encryption enabled for every vault (`vaults/default.db` and `vaults/<vault-id>.db`).

Vault registration and device operations take a nonblocking, exclusive journal
file lock. The guard explicitly unlocks before closing the file so a descriptor
inherited during process creation cannot prolong a completed operation's lock.
Concurrent operations still fail while the guard is held.

## Current Schema Version: `38`

| Table(s) | Purpose |
| :--- | :--- |
| `hosts`, `groups`, `identities` | Vault-scoped inventory; Schema 32 adds `sync_id` and `unresolved_identity_sync_id` / `unresolved_identity_name` / `auth_dependency_unresolved` |
| `vault_host_passwords` (Schema 36) | Encrypted password envelopes bound to the vault and host, not plaintext or OS credential references |
| `vault_ssh_key_envelopes` (Schema 37) | Vault-encrypted portable OpenSSH software keys (optional source passphrase), bound to the identity and vault |
| `vault_staged_identity_passwords`, `vault_identity_passwords` (Schema 38) | Encrypted Password identity records and optional legacy preparation metadata; desktop login never attempts legacy Keychain migration |
| `snippets`, `tunnels`, `workspaces` | Vault-scoped reusable scripts, SSH port-forwarding rules, and saved multi-session layouts. Starter snippet import checks for an empty library and inserts the set in one transaction |
| `sftp_transfers`, `session_recordings` | Transfer history and opt-in Asciicast v2 recording metadata |
| `cloud_providers`, `discovered_hosts` | Local infrastructure provider records and merged discovery inventory |
| `credential_operations` (Schema 31) | Crash-safe journal (`Planned` → `Staged` → `Committed` → `Completed`/`RolledBack`) for OS credential mutations |
| `vault_mutations`, `vault_sync_state`, `sync_snapshots` | Outbound sync outbox, cursor/revision state, and local historical encrypted snapshots |
| `vault_contexts`, `vault_server_connections`, `enrolled_devices`, `device_replacements` | Default-vault registry, server bindings, and Ed25519/X25519 enrollment state (Schemas 20–30) |

## Transactional & Migration Guarantees

- **Schema Compatibility:** `HostStore::open_with_key` rejects a newer schema with upgrade guidance. It rereads older schemas under the write lock and runs all required steps in one transaction on a background task in the desktop app.
- **Encrypted Recovery Copy:** Existing numbered encrypted vaults are copied before schema changes. The database and any WAL are checked against the source, and the copy is reopened read-only at the original schema using the original key. The verified checkpoint is published before DDL; failed verification aborts the upgrade. The final schema and its SQLite integrity are verified before commit. Unversioned nonempty encrypted vaults are checkpointed and never treated as fresh databases.
- **Fail-Closed Encryption:** Opening an encrypted vault path without its 256-bit DEK is refused before any SQLite file creation or query executes.
- **Atomic Host+Identity+Sync Commits:** `save_host_with_identity_and_journal_tx_inner` creates/updates the identity and host, serializes sanitized sync payloads, updates `vault_mutations`, and marks `credential_operations` as `Committed` in a single SQLite transaction.

- **Identity password migration staging:** Schema 38 is additive. The schema upgrade does not call the OS credential store. Staging later requires the owning encrypted vault and an owned credential reference, checks for concurrent edits, and verifies authenticated readback before committing. Staging does not change the live credential reference. The separate activation transaction verifies and switches it to a vault marker and records the retired reference without deleting the original OS credential. The encrypted recovery format rejects older readers rather than letting them restore migrated identities into the OS credential store.

See [Database Migrations](../development/database-migrations.md) for contributor rules.

## Vault ownership and synchronization

The default vault is created during setup and owns both its own inventory and the registry of other vaults. The registry stores metadata such as the vault ID, name, database location and Shellumi Server binding. It does not own another vault’s hosts, credentials, snippets, or tunnels. Every additional personal vault has its own encrypted local database. A Server vault has a separate encrypted local replica and publishes through its associated Server, never through personal Drive.

A host login or Password identity is stored with its owning record in the active vault. Local vaults can save credentials independently of Drive consent. Standard personal Drive sync uses a single authenticated encrypted snapshot format for inventory and password envelopes, with no separate credential opt-in. Keychain can unlock a vault; host login does not read a Keychain password. The SSH process receives an opaque, short-lived, single-use ticket and can redeem it only for the scoped password prompt.

Drive coverage for extended groups, imported SSH keys and other record types is tracked in the [feature matrix](../reference/feature-matrix.md). These limitations do not change vault ownership. Shared-vault credentials use epoch-bound authorization separate from personal Drive sync.
