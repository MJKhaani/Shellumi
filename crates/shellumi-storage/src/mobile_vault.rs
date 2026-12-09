//! Shared, UI-independent local vault entry point for native mobile clients.
//! Uses the desktop manifest and Turso storage. The platform must supply an
//! app-private root and serialize access to each open vault.

use crate::{HostStore, LEGACY_LOCAL_VAULT_ID};
use shellumi_core::{VaultId, VaultKey, VaultManifest, MANIFEST_FORMAT_VERSION};
use std::path::{Path, PathBuf};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum LocalVaultState {
    Missing,
    Incomplete,
    Ready,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum MobileVaultError {
    InvalidPassword,
    InvalidName,
    AlreadyExists,
    MissingOrIncomplete,
    InvalidManifest,
    UnlockFailed,
    Storage,
    Io,
}

pub struct MobileLocalVault {
    store: HostStore,
}

fn paths(root: &Path) -> (PathBuf, PathBuf) {
    let db = root.join("vaults").join("default.db");
    let id = VaultId::new(LEGACY_LOCAL_VAULT_ID).expect("constant vault ID");
    let manifest = VaultManifest::manifest_path_for_vault(&db, &id);
    (db, manifest)
}

// Symlinks and non-regular files are never treated as missing.
fn file_state(path: &Path) -> Result<Option<bool>, MobileVaultError> {
    match std::fs::symlink_metadata(path) {
        Ok(meta) => Ok(Some(meta.is_file() && meta.len() > 0)),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(_) => Err(MobileVaultError::Io),
    }
}

pub fn default_vault_state(root: &Path) -> Result<LocalVaultState, MobileVaultError> {
    let (db, manifest) = paths(root);
    let db_state = file_state(&db)?;
    let manifest_state = file_state(&manifest)?;
    match (db_state, manifest_state) {
        (None, None) => {
            // Stranded database journals or an interrupted setup marker must
            // not be interpreted as a new empty vault.
            for suffix in ["-wal", "-shm", "-journal"] {
                let mut name = db.as_os_str().to_os_string();
                name.push(suffix);
                if file_state(Path::new(&name))?.is_some() {
                    return Ok(LocalVaultState::Incomplete);
                }
            }
            Ok(LocalVaultState::Missing)
        }
        (Some(true), Some(true)) => Ok(LocalVaultState::Ready),
        _ => Ok(LocalVaultState::Incomplete),
    }
}

impl MobileLocalVault {
    /// New vault only. If initialization is interrupted, keep the manifest
    /// and database for explicit recovery; never overwrite either on retry.
    /// Recovery-code provisioning and remote restore are separate operations.
    pub async fn create_default(
        root: &Path,
        name: &str,
        password: &str,
    ) -> Result<Self, MobileVaultError> {
        if password.len() > 1024 || shellumi_core::sync::validate_vault_password(password).is_err()
        {
            return Err(MobileVaultError::InvalidPassword);
        }
        if name.trim().is_empty() || name.len() > 128 || name.chars().any(char::is_control) {
            return Err(MobileVaultError::InvalidName);
        }
        if default_vault_state(root)? != LocalVaultState::Missing {
            return Err(MobileVaultError::AlreadyExists);
        }
        let (db, manifest_path) = paths(root);
        let db_path = db.to_str().ok_or(MobileVaultError::Io)?;
        let id = VaultId::new(LEGACY_LOCAL_VAULT_ID).expect("constant vault ID");
        let key = VaultKey::generate().map_err(|_| MobileVaultError::Storage)?;
        let envelope = key
            .wrap_with_password(&id, password)
            .map_err(|_| MobileVaultError::Storage)?;
        let manifest = VaultManifest::new(
            id.as_str().to_owned(),
            name.trim().to_owned(),
            envelope,
            None,
            false,
        );
        // Create-only manifest claims this vault before opening the database.
        // A competing create cannot replace the winning wrapped DEK.
        manifest
            .save_new_to_path(&manifest_path)
            .map_err(|_| MobileVaultError::Io)?;
        std::fs::create_dir_all(db.parent().ok_or(MobileVaultError::Io)?)
            .map_err(|_| MobileVaultError::Io)?;
        let mut store = HostStore::open_with_key(db_path, Some(&key))
            .await
            .map_err(|_| MobileVaultError::Storage)?;
        store.set_vault_id(id.clone());
        let context = shellumi_core::VaultContext::new(id, shellumi_core::VaultLocation::Local);
        store
            .register_vault_context(name.trim(), &context)
            .await
            .map_err(|_| MobileVaultError::Storage)?;
        store
            .checkpoint_truncate()
            .await
            .map_err(|_| MobileVaultError::Storage)?;
        Ok(Self { store })
    }

    /// Existing vault only. Never create a database or replace a manifest if
    /// the password is wrong or either file is missing.
    pub async fn unlock_default(root: &Path, password: &str) -> Result<Self, MobileVaultError> {
        if password.is_empty() || password.len() > 1024 {
            return Err(MobileVaultError::InvalidPassword);
        }
        if default_vault_state(root)? != LocalVaultState::Ready {
            return Err(MobileVaultError::MissingOrIncomplete);
        }
        let (db, manifest_path) = paths(root);
        let db_path = db.to_str().ok_or(MobileVaultError::Io)?;
        let id = VaultId::new(LEGACY_LOCAL_VAULT_ID).expect("constant vault ID");
        let manifest = VaultManifest::load_from_path(&manifest_path)
            .map_err(|_| MobileVaultError::InvalidManifest)?;
        if manifest.vault_id != id.as_str() || manifest.format_version != MANIFEST_FORMAT_VERSION {
            return Err(MobileVaultError::InvalidManifest);
        }
        let key = manifest
            .unlock(password)
            .map_err(|_| MobileVaultError::UnlockFailed)?;
        let mut store = HostStore::open_existing_with_key(db_path, Some(&key))
            .await
            .map_err(|_| MobileVaultError::Storage)?;
        store.set_vault_id(id);
        Ok(Self { store })
    }

    /// Reuse the actual shared storage API for inventory, groups, identities,
    /// snippets, workspaces, tunnels and other vault-scoped objects.
    pub fn store(&self) -> &HostStore {
        &self.store
    }

    pub fn store_mut(&mut self) -> &mut HostStore {
        &mut self.store
    }

    /// Consume the handle on lock; the caller must drop all derived UI state
    /// and stop active sessions. Do not cache decrypted passwords in the UI.
    pub async fn lock(self) -> Result<(), MobileVaultError> {
        self.store
            .checkpoint_truncate()
            .await
            .map_err(|_| MobileVaultError::Storage)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use shellumi_core::SshDestination;

    #[tokio::test]
    async fn mobile_vault_round_trip_uses_desktop_storage_and_manifest() {
        let root = tempfile::tempdir().unwrap();
        let root = root.path();
        assert_eq!(default_vault_state(root), Ok(LocalVaultState::Missing));
        let mut vault = MobileLocalVault::create_default(root, "Default", "Test-password-123!")
            .await
            .unwrap();
        assert_eq!(default_vault_state(root), Ok(LocalVaultState::Ready));
        let target = SshDestination::new("example.invalid", "admin", 22).unwrap();
        vault
            .store_mut()
            .add("Test SSH", &target, None, &[], None, None)
            .await
            .unwrap();
        vault.lock().await.unwrap();

        let (db, manifest_path) = paths(root);
        let manifest_before = std::fs::read(&manifest_path).unwrap();
        assert!(matches!(
            MobileLocalVault::create_default(root, "Other", "Another-password-123!").await,
            Err(MobileVaultError::AlreadyExists)
        ));
        assert!(matches!(
            MobileLocalVault::unlock_default(root, "wrong password").await,
            Err(MobileVaultError::UnlockFailed)
        ));
        assert_eq!(std::fs::read(&manifest_path).unwrap(), manifest_before);

        let manifest = VaultManifest::load_from_path(&manifest_path).unwrap();
        let key = manifest.unlock("Test-password-123!").unwrap();
        let desktop = HostStore::open_existing_with_key(db.to_str().unwrap(), Some(&key))
            .await
            .unwrap();
        let hosts = desktop.list().await.unwrap();
        assert_eq!(hosts.len(), 1);
        assert_eq!(hosts[0].name, "Test SSH");
        drop(desktop);

        let reopened = MobileLocalVault::unlock_default(root, "Test-password-123!")
            .await
            .unwrap();
        assert_eq!(reopened.store().list().await.unwrap().len(), 1);
        reopened.lock().await.unwrap();
    }

    #[tokio::test]
    async fn mobile_vault_rejects_invalid_password_before_writing() {
        let dir = tempfile::tempdir().unwrap();
        assert!(matches!(
            MobileLocalVault::create_default(dir.path(), "Default", "test password 123").await,
            Err(MobileVaultError::InvalidPassword)
        ));
        assert_eq!(
            default_vault_state(dir.path()),
            Ok(LocalVaultState::Missing)
        );
    }

    #[tokio::test]
    async fn mobile_vault_refuses_incomplete_or_existing_data() {
        let dir = tempfile::tempdir().unwrap();
        let (db, _) = paths(dir.path());
        std::fs::create_dir_all(db.parent().unwrap()).unwrap();
        std::fs::write(&db, b"existing data").unwrap();
        assert_eq!(
            default_vault_state(dir.path()),
            Ok(LocalVaultState::Incomplete)
        );
        assert!(matches!(
            MobileLocalVault::create_default(dir.path(), "Default", "Test-password-123!").await,
            Err(MobileVaultError::AlreadyExists)
        ));
        assert!(matches!(
            MobileLocalVault::unlock_default(dir.path(), "Test-password-123!").await,
            Err(MobileVaultError::MissingOrIncomplete)
        ));
        assert_eq!(std::fs::read(db).unwrap(), b"existing data");
    }
}
