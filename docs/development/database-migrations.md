# Database Migrations

[Docs Home](../README.md) / [Development](README.md) / Database Migrations

---

Shellumi uses local Turso SQLite databases at **`SCHEMA_VERSION = 33`** (`crates/shellumi-storage/src/lib.rs`).

## Rules for Schema Changes

1. **Transactional & Idempotent:** Wrap every migration step in `BEGIN IMMEDIATE` / `COMMIT` and check `PRAGMA table_info(<table>)` before `ALTER TABLE ADD COLUMN`.
2. **Preserve Existing Data:** Never drop or overwrite user rows during migration.
3. **Reject Future Schemas:** Opening a database with `PRAGMA user_version > SCHEMA_VERSION` must fail closed (`UnsupportedSchemaVersion`).
4. **Required Regression Tests:** Add tests for:
   - Clean upgrade from previous schema version(s).
   - Rollback on injected failure leaving `PRAGMA user_version` and indexes intact.
   - Reopen persistence after migration.
   - Rejection of `SCHEMA_VERSION + 1`.

### Schema 33

Adds nullable `parent_group` and `windows_identity_id` to groups, with a vault/parent index. Existing group identity IDs remain in the SSH/Linux slot; no Windows credential is inferred from a legacy identity. Review existing RDP/VNC groups and explicitly assign compatible credentials. The current portable snapshot format cannot preserve the added links, so extended-group export/import is rejected pending portable identity remapping and server compatibility. The migration and group transaction tests require CI verification.
