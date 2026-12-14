//! Schema compatibility and recovery checkpoints for existing encrypted vaults.
use crate::{StorageError, SCHEMA_VERSION};
use shellumi_core::VaultKey;
use std::fs::{self, File, OpenOptions};
use std::io::{self, Read};
use std::path::{Path, PathBuf};
use turso::{Builder, Connection, Database};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum SchemaPlan {
    Initialize,
    Current,
    Upgrade { from: i64, to: i64 },
}

impl SchemaPlan {
    pub(crate) fn for_version(version: i64) -> Result<Self, StorageError> {
        match version {
            0 => Ok(Self::Initialize),
            SCHEMA_VERSION => Ok(Self::Current),
            1..SCHEMA_VERSION => Ok(Self::Upgrade {
                from: version,
                to: SCHEMA_VERSION,
            }),
            _ => Err(StorageError::UnsupportedSchema(version)),
        }
    }
}

pub(crate) async fn open_database(
    path: &str,
    key: Option<&VaultKey>,
) -> Result<Database, StorageError> {
    open_database_with_access(path, key, false).await
}

async fn open_database_with_access(
    path: &str,
    key: Option<&VaultKey>,
    read_only: bool,
) -> Result<Database, StorageError> {
    let builder = Builder::new_local(path).read_only(read_only);
    let builder = if let Some(key) = key {
        builder
            .experimental_encryption(true)
            .with_encryption(turso::core::EncryptionOpts {
                cipher: "aes256gcm".to_string(),
                hexkey: hex::encode(key.expose_bytes()),
            })
    } else {
        builder
    };
    Ok(builder.build().await?)
}

pub(crate) async fn version(connection: &Connection) -> Result<i64, StorageError> {
    let mut rows = connection.query("PRAGMA user_version", ()).await?;
    Ok(rows
        .next()
        .await?
        .ok_or(StorageError::MissingSchemaVersion)?
        .get(0)?)
}

pub(crate) async fn is_empty_schema(connection: &Connection) -> Result<bool, StorageError> {
    let mut rows = connection
        .query("SELECT 1 FROM sqlite_schema LIMIT 1", ())
        .await?;
    Ok(rows.next().await?.is_none())
}

/// A valid version number is not sufficient if a database page or WAL
/// frame cannot be read. Fail closed without logging or exposing raw rows.
pub(crate) async fn check_integrity(connection: &Connection) -> Result<(), StorageError> {
    let mut rows = connection.query("PRAGMA quick_check", ()).await?;
    let result = rows
        .next()
        .await?
        .map(|row| row.get::<String>(0))
        .transpose()?;
    if result.as_deref() != Some("ok") || rows.next().await?.is_some() {
        return Err(StorageError::Serialization(
            "Database integrity verification failed".into(),
        ));
    }
    Ok(())
}

fn checksum(path: &Path) -> io::Result<ring::digest::Digest> {
    let mut file = File::open(path)?;
    let mut context = ring::digest::Context::new(&ring::digest::SHA256);
    let mut buf = [0; 65536];
    loop {
        let read = file.read(&mut buf)?;
        if read == 0 {
            return Ok(context.finish());
        }
        context.update(&buf[..read]);
    }
}

fn copy_file(source: &Path, target: &Path) -> io::Result<()> {
    let mut source = File::open(source)?;
    let mut options = OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt as _;
        options.mode(0o600);
    }
    let mut target = options.open(target)?;
    io::copy(&mut source, &mut target)?;
    target.sync_all()
}

fn wal_path(path: &Path) -> PathBuf {
    let mut base = path.as_os_str().to_owned();
    base.push("-wal");
    base.into()
}

fn fingerprint(path: &Path) -> io::Result<Option<ring::digest::Digest>> {
    match fs::symlink_metadata(path) {
        Ok(meta) if meta.is_file() => checksum(path).map(Some),
        Ok(_) => Err(io::Error::other("not a regular database file")),
        Err(err) if err.kind() == io::ErrorKind::NotFound => Ok(None),
        Err(err) => Err(err),
    }
}

fn same(first: Option<&ring::digest::Digest>, second: Option<&ring::digest::Digest>) -> bool {
    first.map(|digest| digest.as_ref()) == second.map(|digest| digest.as_ref())
}

// Called under BEGIN IMMEDIATE before issuing any schema DDL. SQL writers are
// excluded; a passive checkpoint may still change the physical DB/WAL, so both
// source fingerprints and both copies must match before we proceed.
pub(crate) async fn backup_encrypted(
    source: &Path,
    key: &VaultKey,
    from: i64,
    to: i64,
) -> Result<PathBuf, StorageError> {
    let result: io::Result<PathBuf> = async {
        let parent = source
            .parent()
            .filter(|parent| !parent.as_os_str().is_empty())
            .unwrap_or_else(|| Path::new("."));
        let name = source
            .file_name()
            .ok_or_else(|| io::Error::other("missing database name"))?;
        let prefix = format!(".{}.schema-{from}-to-{to}-", name.to_string_lossy());
        let mut temp = tempfile::Builder::new();
        temp.prefix(".shellumi-schema-staging-");
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt as _;
            temp.permissions(fs::Permissions::from_mode(0o700));
        }
        let staging = temp.tempdir_in(parent)?;
        let target = staging.path().join(name);
        let source_wal = wal_path(source);
        let target_wal = wal_path(&target);

        let db_before = fingerprint(source)?;
        let wal_before = fingerprint(&source_wal)?;
        if db_before.is_none() {
            return Err(io::Error::other("missing database"));
        }
        copy_file(source, &target)?;
        if wal_before.is_some() {
            copy_file(&source_wal, &target_wal)?;
        }
        // Reopen the copy with the original vault key without running a migration.
        let target_str = target
            .to_str()
            .ok_or_else(|| io::Error::other("invalid backup path"))?;
        {
            let database = open_database_with_access(target_str, Some(key), true)
                .await
                .map_err(|error| io::Error::other(error.to_string()))?;
            let connection = database
                .connect()
                .map_err(|error| io::Error::other(error.to_string()))?;
            if version(&connection)
                .await
                .map_err(|error| io::Error::other(error.to_string()))?
                != from
            {
                return Err(io::Error::other(
                    "backup schema version does not match the source",
                ));
            }
            check_integrity(&connection)
                .await
                .map_err(|error| io::Error::other(error.to_string()))?;
        }
        // Never present a partially copied directory under the recovery name.
        // Reopening read-only does not checkpoint or rewrite the copied files.
        for (original, copied, expected) in [
            (source, target.as_path(), db_before.as_ref()),
            (
                source_wal.as_path(),
                target_wal.as_ref(),
                wal_before.as_ref(),
            ),
        ] {
            if !same(expected, fingerprint(original)?.as_ref())
                || !same(expected, fingerprint(copied)?.as_ref())
            {
                return Err(io::Error::other(
                    "database files changed while verifying backup",
                ));
            }
        }
        #[cfg(unix)]
        File::open(staging.path())?.sync_all()?;
        let published = parent.join(format!("{prefix}{}", uuid::Uuid::new_v4()));
        fs::rename(staging.path(), &published)?;
        #[cfg(unix)]
        File::open(parent)?.sync_all()?;
        Ok(published)
    }
    .await;
    result.map_err(|error| {
        tracing::error!(from, to, %error, "Encrypted pre-upgrade vault backup failed");
        StorageError::SchemaBackupFailed { from, to }
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{HostStore, SessionRecordingRecord};

    #[tokio::test]
    async fn encrypted_schema_35_upgrade_backs_up_and_preserves_recordings() {
        let temp = tempfile::tempdir().unwrap();
        let db_path = temp.path().join("recordings.db");
        let path = db_path.to_str().unwrap();
        let key = VaultKey::generate().unwrap();
        let mut old = HostStore::open_with_key(path, Some(&key)).await.unwrap();
        let recording = SessionRecordingRecord {
            id: "preserved-recording".into(),
            session_id: "fixture".into(),
            host_id: None,
            title: "Schema 35 fixture".into(),
            duration_secs: 1.0,
            event_count: 1,
            byte_size: 10,
            cast_data: "{\"version\":2,\"width\":80,\"height\":24}\n[0.1,\"o\",\"fixture\"]\n"
                .into(),
            recorded_at: "2026-12-01T10:00:00Z".into(),
            created_at: "2026-12-01T10:00:01Z".into(),
        };
        old.save_session_recording(&recording).await.unwrap();
        old.connection
            .execute("DROP TABLE vault_host_passwords", ())
            .await
            .unwrap();
        old.connection
            .execute("PRAGMA user_version = 35", ())
            .await
            .unwrap();
        drop(old);

        let backups = || {
            fs::read_dir(temp.path())
                .unwrap()
                .map(|entry| entry.unwrap().path())
                .filter(|entry| entry.is_dir())
                .collect::<Vec<_>>()
        };
        let upgraded = HostStore::open_existing_with_key(path, Some(&key))
            .await
            .unwrap();
        assert_eq!(version(&upgraded.connection).await.unwrap(), SCHEMA_VERSION);
        assert_eq!(
            upgraded.get_session_recording(&recording.id).await.unwrap(),
            Some(recording.clone())
        );
        assert_eq!(backups().len(), 1);
        let backup_path = backups().pop().unwrap().join("recordings.db");
        let db = open_database(backup_path.to_str().unwrap(), Some(&key))
            .await
            .unwrap();
        let backup = db.connect().unwrap();
        assert_eq!(version(&backup).await.unwrap(), 35);
        let mut rows = backup
            .query(
                "SELECT cast_data FROM session_recordings WHERE id = ?",
                (recording.id.as_str(),),
            )
            .await
            .unwrap();
        assert_eq!(
            rows.next()
                .await
                .unwrap()
                .unwrap()
                .get::<String>(0)
                .unwrap(),
            recording.cast_data
        );
        drop(upgraded);

        let reopened = HostStore::open_existing_with_key(path, Some(&key))
            .await
            .unwrap();
        assert!(reopened
            .get_session_recording(&recording.id)
            .await
            .unwrap()
            .is_some());
        assert_eq!(backups().len(), 1);
    }

    #[tokio::test]
    async fn failed_encrypted_upgrade_retains_old_schema_and_a_recovery_copy() {
        let temp = tempfile::tempdir().unwrap();
        let path = temp.path().join("rollback.db");
        let path = path.to_str().unwrap();
        let key = VaultKey::generate().unwrap();
        let old = HostStore::open_with_key(path, Some(&key)).await.unwrap();
        // An invalid table makes the compatibility query fail after the
        // earlier migration step has already set the version to 35.
        old.connection
            .execute("DROP TABLE vault_host_passwords", ())
            .await
            .unwrap();
        old.connection
            .execute("CREATE TABLE vault_host_passwords (dummy TEXT)", ())
            .await
            .unwrap();
        old.connection
            .execute("PRAGMA user_version = 34", ())
            .await
            .unwrap();
        drop(old);
        assert!(matches!(
            HostStore::open_existing_with_key(path, Some(&key)).await,
            Err(StorageError::SchemaUpgradeFailed { from: 34, .. })
        ));
        let database = open_database(path, Some(&key)).await.unwrap();
        assert_eq!(version(&database.connect().unwrap()).await.unwrap(), 34);
        let count = fs::read_dir(temp.path())
            .unwrap()
            .filter(|entry| entry.as_ref().unwrap().path().is_dir())
            .count();
        assert_eq!(count, 1);
    }

    #[tokio::test]
    async fn encrypted_schema_36_upgrade_preserves_identities_and_creates_empty_ssh_key_storage() {
        let temp = tempfile::tempdir().unwrap();
        let db_path = temp.path().join("vault.db");
        let path = db_path.to_str().unwrap();
        let key = VaultKey::generate().unwrap();
        let mut old = HostStore::open_with_key(path, Some(&key)).await.unwrap();
        let identity = shellumi_core::NewIdentity::new(
            "Existing",
            "operator",
            shellumi_core::AuthMethod::Agent,
        )
        .unwrap();
        let id = old.create_identity(&identity).await.unwrap();
        old.connection
            .execute("DROP TABLE vault_ssh_key_envelopes", ())
            .await
            .unwrap();
        old.connection
            .execute("PRAGMA user_version = 36", ())
            .await
            .unwrap();
        drop(old);

        let new = HostStore::open_existing_with_key(path, Some(&key))
            .await
            .unwrap();
        assert_eq!(version(&new.connection).await.unwrap(), SCHEMA_VERSION);
        assert_eq!(
            new.get_identity(id).await.unwrap().unwrap().name,
            "Existing"
        );
        {
            let mut rows = new
                .connection
                .query("SELECT fingerprint FROM vault_ssh_key_envelopes", ())
                .await
                .unwrap();
            assert!(rows.next().await.unwrap().is_none());
        }

        let backup_path = fs::read_dir(temp.path())
            .unwrap()
            .map(|entry| entry.unwrap().path())
            .find(|path| path.is_dir())
            .unwrap()
            .join("vault.db");
        let old_backup = open_database(backup_path.to_str().unwrap(), Some(&key))
            .await
            .unwrap();
        let old_connection = old_backup.connect().unwrap();
        assert_eq!(version(&old_connection).await.unwrap(), 36);
        assert!(old_connection
            .query("SELECT fingerprint FROM vault_ssh_key_envelopes", ())
            .await
            .is_err());
    }

    #[tokio::test]
    async fn encrypted_schema_38_upgrade_preserves_snippets_and_keeps_recovery_copy() {
        let temp = tempfile::tempdir().unwrap();
        let db_path = temp.path().join("vault.db");
        let path = db_path.to_str().unwrap();
        let key = VaultKey::generate().unwrap();
        let mut old = HostStore::open_with_key(path, Some(&key)).await.unwrap();
        let snippet =
            shellumi_core::Snippet::new("Existing", "pwd", None, &["legacy".into()]).unwrap();
        let id = old.add_snippet(&snippet).await.unwrap();
        old.connection
            .execute("DROP TABLE snippet_packages", ())
            .await
            .unwrap();
        old.connection
            .execute("PRAGMA user_version = 38", ())
            .await
            .unwrap();
        drop(old);
        for _ in 0..2 {
            let new = HostStore::open_existing_with_key(path, Some(&key))
                .await
                .unwrap();
            assert_eq!(version(&new.connection).await.unwrap(), SCHEMA_VERSION);
            let saved = new.get_snippet(id).await.unwrap().unwrap();
            assert_eq!(saved.name, snippet.name);
            assert_eq!(saved.tags, snippet.tags);
            assert!(new.list_snippet_packages().await.unwrap().is_empty());
        }
        let backups: Vec<_> = fs::read_dir(temp.path())
            .unwrap()
            .map(|entry| entry.unwrap().path())
            .filter(|path| path.is_dir())
            .collect();
        assert_eq!(backups.len(), 1);
        let backup = backups[0].join("vault.db");
        let source = open_database(backup.to_str().unwrap(), Some(&key))
            .await
            .unwrap();
        assert_eq!(version(&source.connect().unwrap()).await.unwrap(), 38);
    }

    #[tokio::test]
    async fn encrypted_schema_37_upgrade_preserves_identities_and_creates_password_tables() {
        let temp = tempfile::tempdir().unwrap();
        let db_path = temp.path().join("vault.db");
        let path = db_path.to_str().unwrap();
        let key = VaultKey::generate().unwrap();
        let mut old = HostStore::open_with_key(path, Some(&key)).await.unwrap();
        let identity = shellumi_core::NewIdentity::new(
            "Existing",
            "operator",
            shellumi_core::AuthMethod::Agent,
        )
        .unwrap();
        let id = old.create_identity(&identity).await.unwrap();
        for table in [
            "vault_identity_passwords",
            "vault_staged_identity_passwords",
            "vault_retired_host_passwords",
        ] {
            old.connection
                .execute(&format!("DROP TABLE {table}"), ())
                .await
                .unwrap();
        }
        old.connection
            .execute("PRAGMA user_version = 37", ())
            .await
            .unwrap();
        drop(old);

        let new = HostStore::open_existing_with_key(path, Some(&key))
            .await
            .unwrap();
        assert_eq!(version(&new.connection).await.unwrap(), SCHEMA_VERSION);
        assert_eq!(
            new.get_identity(id).await.unwrap().unwrap().name,
            "Existing"
        );
        {
            let mut rows = new
                .connection
                .query("SELECT identity_id FROM vault_identity_passwords", ())
                .await
                .unwrap();
            assert!(rows.next().await.unwrap().is_none());
        }

        let backup_path = fs::read_dir(temp.path())
            .unwrap()
            .map(|entry| entry.unwrap().path())
            .find(|path| path.is_dir())
            .unwrap()
            .join("vault.db");
        let old_backup = open_database(backup_path.to_str().unwrap(), Some(&key))
            .await
            .unwrap();
        let old_connection = old_backup.connect().unwrap();
        assert_eq!(version(&old_connection).await.unwrap(), 37);
        assert!(old_connection
            .query("SELECT identity_id FROM vault_identity_passwords", ())
            .await
            .is_err());
    }

    #[tokio::test]
    async fn encrypted_unversioned_database_is_preserved_instead_of_initialized() {
        let temp = tempfile::tempdir().unwrap();
        let db_path = temp.path().join("unversioned.db");
        let path = db_path.to_str().unwrap();
        let key = VaultKey::generate().unwrap();
        let raw = open_database(path, Some(&key)).await.unwrap();
        let conn = raw.connect().unwrap();
        conn.execute("CREATE TABLE legacy_data (value TEXT NOT NULL)", ())
            .await
            .unwrap();
        conn.execute("INSERT INTO legacy_data VALUES ('preserve me')", ())
            .await
            .unwrap();
        drop(conn);
        drop(raw);

        assert!(matches!(
            HostStore::open_existing_with_key(path, Some(&key)).await,
            Err(StorageError::SchemaContentConflict(_))
        ));
        let recovery = fs::read_dir(temp.path())
            .unwrap()
            .map(|entry| entry.unwrap().path())
            .find(|path| path.is_dir())
            .unwrap()
            .join("unversioned.db");
        for candidate in [db_path, recovery] {
            let database = open_database_with_access(candidate.to_str().unwrap(), Some(&key), true)
                .await
                .unwrap();
            let conn = database.connect().unwrap();
            assert_eq!(version(&conn).await.unwrap(), 0);
            let mut rows = conn
                .query("SELECT value FROM legacy_data", ())
                .await
                .unwrap();
            assert_eq!(
                rows.next()
                    .await
                    .unwrap()
                    .unwrap()
                    .get::<String>(0)
                    .unwrap(),
                "preserve me"
            );
        }
    }

    #[tokio::test]
    async fn unreadable_recovery_source_never_publishes_a_backup() {
        let temp = tempfile::tempdir().unwrap();
        let source = temp.path().join("corrupt.db");
        fs::write(&source, b"not a database").unwrap();
        let key = VaultKey::generate().unwrap();
        assert!(matches!(
            backup_encrypted(&source, &key, 36, 37).await,
            Err(StorageError::SchemaBackupFailed { from: 36, to: 37 })
        ));
        assert_eq!(fs::read(&source).unwrap(), b"not a database");
        assert_eq!(fs::read_dir(temp.path()).unwrap().count(), 1);
    }

    #[test]
    fn rejects_future_schema_with_upgrade_guidance() {
        let newer = SCHEMA_VERSION + 1;
        let error = SchemaPlan::for_version(newer).unwrap_err();
        assert!(matches!(error, StorageError::UnsupportedSchema(found) if found == newer));
        let message = error.to_string();
        assert!(message.contains("Open it with a newer Shellumi build"));
        assert!(message.contains("Do not reset the vault"));
    }
}
