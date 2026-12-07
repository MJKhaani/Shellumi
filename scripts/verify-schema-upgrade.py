#!/usr/bin/env python3
"""Reject a schema bump without a corresponding migration and upgrade plan."""
import re
from pathlib import Path

root = Path(__file__).resolve().parents[1]
storage = root / "crates/shellumi-storage/src"
migration = (storage / "lib.rs").read_text(encoding="utf-8")
plan = (root / "docs/development/database-migrations.md").read_text(encoding="utf-8")
schema = re.search(r"^const SCHEMA_VERSION: i64 = (\d+);$", migration, re.M)
if schema is None:
    raise SystemExit("Cannot find SCHEMA_VERSION")
version = int(schema[1])
production = migration.split("#[cfg(test)]\nmod tests", 1)[0]
if f"SCHEMA_VERSION = {version}`" not in plan:
    raise SystemExit(f"Document the new SCHEMA_VERSION = {version}")
if f'if version < {version} {{' not in production or (
    f'tx.execute("PRAGMA user_version = {version}", ()).await?;' not in production
):
    raise SystemExit(f"Missing transactional migration to schema {version}")
entry = re.search(rf"^### Schema {version}\n(.*?)(?=^### |\Z)", plan, re.M | re.S)
if entry is None:
    raise SystemExit(f"Missing upgrade plan for schema {version}")
for key in ("From", "Changes", "Recovery", "Regression"):
    if not re.search(rf"^- \*\*{key}:\*\* \S", entry[1], re.M):
        raise SystemExit(f"Missing {key} in schema {version} upgrade plan")
regression = re.search(r"^- \*\*Regression:\*\* `(\w+)`", entry[1], re.M)
if regression is None or not any(
    f"fn {regression[1]}(" in path.read_text(encoding="utf-8")
    for path in storage.rglob("*.rs")
):
    raise SystemExit(f"Schema {version} needs a named storage regression test")
if not re.search(rf"schema_{version - 1}_", regression[1]):
    raise SystemExit(f"Schema {version} needs a test named for its previous schema fixture")
print(f"Verified the schema {version} migration and documented upgrade plan")
