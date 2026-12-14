# Database Migrations

[Docs Home](../README.md) / [Development](README.md) / Database Migrations

---

Shellumi uses local Turso SQLite databases at **`SCHEMA_VERSION = 39`** (`crates/shellumi-storage/src/lib.rs`).

## Required In-App Upgrade Plan

1. **Plan before changing the vault.** On first vault open, independent of how the executable was installed, inspect `PRAGMA user_version`. Current databases need no migration; future databases fail closed with the supported version and upgrade guidance. An unversioned database containing schema objects is not treated as an empty vault; retain an encrypted recovery copy if applicable, and stop without guessing its format. Recheck the version inside `BEGIN IMMEDIATE` before backing up or changing an older database.
2. **Verify a recovery copy.** For existing encrypted databases at a numbered older schema, stage the encrypted database and any WAL under the original key before DDL. Confirm matching file fingerprints, reopen read-only, run SQLite integrity verification, then publish the verified recovery folder. Keep the copy private and local; do not make a plaintext export, copy keys, or change credentials. The separate Setup Wizard already stages legacy data migration. For plaintext CLI databases, migrations are transactional; retain an external backup before upgrading.
3. **Apply the whole migration atomically.** Preserve user rows, update the schema version in the same transaction, and commit only if the resulting version matches the client and the numbered upgrade passes SQLite integrity verification. A failed operation must never mark an incomplete migration successful. Opening the upgraded database again must not redo the migration.
4. **For every schema increase:** add a plan below describing the source version, SQL/data changes, compatibility and recovery; update user-facing guidance when behavior changes; add automated previous-schema, data preservation, rollback, reopen, and future-version coverage. CI checks the documented version and latest migration plan. Use a legacy fixture with actual rows, not just a newly created database.

### Schema 33

Adds nullable `parent_group` and `windows_identity_id` to groups, with a vault/parent index. Existing group identity IDs remain in the SSH/Linux slot; no Windows credential is inferred from a legacy identity.

### Schema 34

Adds stable UUIDs to groups and fills missing UUIDs on groups, identities and hosts without rewriting already-published IDs.

### Schema 35

Materializes valid legacy host-only group names as root groups in their own vault. Existing group identities, hierarchy, and sync IDs are not overwritten. Invalid names remain untouched for manual recovery.

### Schema 36

- **From:** Schema 35 directly; older supported schemas run their preceding steps in the same transaction.
- **Changes:** Add `vault_host_passwords` for encrypted, host-bound password envelopes. Do not copy, remove, or invalidate existing Keychain credentials. Hosts, recordings, and other existing rows are unchanged. A nonempty credential table under an older header is rejected rather than adopted.
- **Recovery:** Preserve the encrypted pre-upgrade checkpoint and its original unlock material. Do not set the header back to 35 or open the live upgraded copy in an older build. Reopen after correcting a failed backup or upgrade; consult the [vault upgrade guide](../user-guide/vaults.md#database-upgrades) before recovering a copy.
- **Regression:** `encrypted_schema_35_upgrade_backs_up_and_preserves_recordings`, `failed_encrypted_upgrade_retains_old_schema_and_a_recovery_copy`, and `rejects_future_schema_with_upgrade_guidance`.

### Schema 37

- **From:** Schema 36 directly; earlier supported steps run in the same transaction.
- **Changes:** Add separate authenticated SSH identity-key envelopes, keyed by vault and stable identity ID with public fingerprint uniqueness. Do not copy key files or rewrite identity paths during migration.
- **Recovery:** Verify and retain the encrypted source data/WAL with its original key before DDL. A failed migration leaves the original schema unchanged. Do not reset the vault or downgrade a migrated copy; see [vault upgrades](../user-guide/vaults.md#database-upgrades).
- **Regression:** `encrypted_schema_36_upgrade_preserves_identities_and_creates_empty_ssh_key_storage`, `failed_encrypted_upgrade_retains_old_schema_and_a_recovery_copy`, and `rejects_future_schema_with_upgrade_guidance`.
- **Legacy conversion:** An empty SSH-envelope table is safe to omit when converting a legacy single-file installation. Stop and retain the original source if any envelope exists, rather than copying or silently losing keys bound to the original vault.

### Schema 38

- **From:** Schema 37 directly; earlier migrations run in the same transaction.
- **Changes:** Add separate staging and active tables for encrypted Password identity secrets, and a journal of retired device references for migrated direct host passwords. DDL does not access Keychain or change a saved credential reference. Staging later requires the correct owner-vault key, compares the identity under the write lock, then checks the encrypted copy before commit.
- **Recovery:** Leave the original OS credential in place. The schema-37 checkpoint can be opened with the original unlock material; no old credential is deleted during staging. The separate activation transaction retains a retired reference without deleting it. The encrypted credential backup extension carries active identity passwords separately, so old readers reject it instead of restoring it to Keychain. A conflicting populated password table under a pre-38 schema aborts the upgrade.
- **Regression:** `encrypted_schema_37_upgrade_preserves_identities_and_creates_password_tables`, `staged_identity_password_survives_reopen_without_changing_legacy_credential`, `activated_password_reads_from_vault_and_preserves_old_secret`, and `migration_does_not_read_another_vaults_credential`.

### Schema 39

- **From:** Schema 38 directly; earlier migrations run in the same transaction.
- **Changes:** Add a vault-scoped table for named snippet packages and their OS and shell compatibility. Existing snippets, names, IDs, tags, startup links, and legacy package markers are preserved as-is. Compatibility is not inferred from old tags. Legacy single-file conversion copies package rows only to their owning vault.
- **Recovery:** The app verifies the existing encrypted recovery checkpoint before changing the vault. Failed upgrades leave the old schema untouched. A nonempty package table under an older schema aborts the transaction. Do not lower the schema header to open an upgraded vault in an older client.
- **Regression:** `encrypted_schema_38_upgrade_preserves_snippets_and_keeps_recovery_copy`, `failed_encrypted_upgrade_retains_old_schema_and_a_recovery_copy`, and `rejects_future_schema_with_upgrade_guidance`.

### Encrypted Drive vault snapshot format

- Live vault-password snapshots use a separate authenticated snapshot schema so older clients refuse the revision rather than silently dropping passwords.
- A password envelope is bound to the stable host or identity ID, effective account, and owning vault. Cloud revisions copy the stored ciphertext unchanged. An older metadata record with no password field cannot clear or move a saved password.
- Standard Drive sync selects the encrypted format automatically for each opted-in personal vault. Once an authenticated revision in that format has been accepted, older formats cannot overwrite it. No extra user-facing password upgrade is required.
