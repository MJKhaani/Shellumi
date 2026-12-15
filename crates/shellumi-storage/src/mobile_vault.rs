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
    InvalidVaultId,
    InvalidBackup,
    AlreadyExists,
    MissingOrIncomplete,
    InvalidManifest,
    UnlockFailed,
    Storage,
    Io,
}

pub struct MobileLocalVault {
    store: HostStore,
    key: VaultKey,
}

fn default_id() -> VaultId {
    VaultId::new(LEGACY_LOCAL_VAULT_ID).expect("constant vault ID")
}

fn local_id(value: &str) -> Result<VaultId, MobileVaultError> {
    // Only canonical UUIDs generated for additional local vaults are
    // accepted as path components. Never use a server-supplied path.
    let parsed = uuid::Uuid::parse_str(value).map_err(|_| MobileVaultError::InvalidVaultId)?;
    if parsed.to_string() != value {
        return Err(MobileVaultError::InvalidVaultId);
    }
    VaultId::new(value).map_err(|_| MobileVaultError::InvalidVaultId)
}

fn paths_for(root: &Path, id: &VaultId) -> (PathBuf, PathBuf) {
    let name = if id.as_str() == LEGACY_LOCAL_VAULT_ID {
        "default.db".to_owned()
    } else {
        format!("{}.db", id.as_str())
    };
    let db = root.join("vaults").join(name);
    let manifest = VaultManifest::manifest_path_for_vault(&db, id);
    (db, manifest)
}

#[cfg(test)]
fn paths(root: &Path) -> (PathBuf, PathBuf) {
    paths_for(root, &default_id())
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
    state_for(root, &default_id())
}

pub fn additional_vault_state(root: &Path, id: &str) -> Result<LocalVaultState, MobileVaultError> {
    state_for(root, &local_id(id)?)
}

fn state_for(root: &Path, id: &VaultId) -> Result<LocalVaultState, MobileVaultError> {
    let (db, manifest) = paths_for(root, id);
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
        Self::create_for(root, default_id(), name, password).await
    }

    async fn create_for(
        root: &Path,
        id: VaultId,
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
        if state_for(root, &id)? != LocalVaultState::Missing {
            return Err(MobileVaultError::AlreadyExists);
        }
        let (db, manifest_path) = paths_for(root, &id);
        let db_path = db.to_str().ok_or(MobileVaultError::Io)?;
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
        Ok(Self { store, key })
    }

    /// Existing vault only. Never create a database or replace a manifest if
    /// the password is wrong or either file is missing.
    pub async fn unlock_default(root: &Path, password: &str) -> Result<Self, MobileVaultError> {
        Self::unlock_for(root, default_id(), password).await
    }

    pub async fn unlock_additional(
        root: &Path,
        id: &str,
        password: &str,
    ) -> Result<Self, MobileVaultError> {
        Self::unlock_for(root, local_id(id)?, password).await
    }

    async fn unlock_for(
        root: &Path,
        id: VaultId,
        password: &str,
    ) -> Result<Self, MobileVaultError> {
        if password.is_empty() || password.len() > 1024 {
            return Err(MobileVaultError::InvalidPassword);
        }
        if state_for(root, &id)? != LocalVaultState::Ready {
            return Err(MobileVaultError::MissingOrIncomplete);
        }
        let (db, manifest_path) = paths_for(root, &id);
        let db_path = db.to_str().ok_or(MobileVaultError::Io)?;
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
        Ok(Self { store, key })
    }

    /// Provision another independently encrypted database and register it
    /// in the unlocked default vault. The registry is authoritative; never
    /// silently open an unregistered file or replace one after interruption.
    pub async fn create_additional(
        &mut self,
        root: &Path,
        name: &str,
        password: &str,
    ) -> Result<String, MobileVaultError> {
        if self.store.vault_id().as_str() != LEGACY_LOCAL_VAULT_ID {
            return Err(MobileVaultError::InvalidVaultId);
        }
        if password.len() > 1024 || shellumi_core::sync::validate_vault_password(password).is_err()
        {
            return Err(MobileVaultError::InvalidPassword);
        }
        if name.trim().is_empty() || name.len() > 128 || name.chars().any(char::is_control) {
            return Err(MobileVaultError::InvalidName);
        }
        let id = local_id(&uuid::Uuid::new_v4().to_string())?;
        let context =
            shellumi_core::VaultContext::new(id.clone(), shellumi_core::VaultLocation::Local);
        self.store
            .register_vault_context(name.trim(), &context)
            .await
            .map_err(|_| MobileVaultError::Storage)?;
        self.store
            .checkpoint_truncate()
            .await
            .map_err(|_| MobileVaultError::Storage)?;
        // Once registered, retain incomplete entries for recovery on error.
        let secondary = Self::create_for(root, id.clone(), name, password).await?;
        secondary.lock().await?;
        Ok(id.as_str().to_owned())
    }

    /// Generate or explicitly rotate the random recovery code, requiring the
    /// current primary password even while the vault is unlocked. The plaintext
    /// code is returned once and is never persisted alongside its envelope.
    pub fn generate_recovery_code(
        &self,
        root: &Path,
        password: &str,
    ) -> Result<zeroize::Zeroizing<String>, MobileVaultError> {
        if password.is_empty() || password.len() > 1024 {
            return Err(MobileVaultError::InvalidPassword);
        }
        let id = self.store.vault_id();
        let (_, path) = paths_for(root, id);
        let mut manifest =
            VaultManifest::load_from_path(&path).map_err(|_| MobileVaultError::InvalidManifest)?;
        if manifest.vault_id != id.as_str() || manifest.format_version != MANIFEST_FORMAT_VERSION {
            return Err(MobileVaultError::InvalidManifest);
        }
        let verified = VaultKey::unwrap_with_password(id, password, &manifest.primary_envelope)
            .map_err(|_| MobileVaultError::UnlockFailed)?;
        if verified.expose_bytes() != self.key.expose_bytes() {
            return Err(MobileVaultError::UnlockFailed);
        }
        let code = zeroize::Zeroizing::new(
            VaultKey::generate_recovery_code().map_err(|_| MobileVaultError::Storage)?,
        );
        manifest
            .set_recovery_key(&self.key, &code)
            .map_err(|_| MobileVaultError::Storage)?;
        manifest
            .save_to_path(&path)
            .map_err(|_| MobileVaultError::Io)?;
        Ok(code)
    }

    /// Import only a reviewed, passphrase-encrypted portable OpenSSH key.
    /// Never expose the vault DEK or save the SSH passphrase here.
    pub async fn import_ssh_identity(
        &mut self,
        name: &str,
        username: &str,
        fingerprint: &str,
        armored: &[u8],
    ) -> Result<i64, crate::StorageError> {
        self.store
            .import_encrypted_ssh_identity(&self.key, name, username, fingerprint, armored)
            .await
    }

    /// Read the still-passphrase-encrypted key for the native SSH worker.
    pub async fn read_ssh_identity(
        &self,
        id: i64,
    ) -> Result<zeroize::Zeroizing<Vec<u8>>, crate::StorageError> {
        self.store.read_encrypted_ssh_identity(&self.key, id).await
    }

    /// Export a signed, encrypted credential backup of the default personal
    /// inventory. This is not ordinary Drive sync or a full vault directory
    /// backup. The separately supplied password wraps the original DEK.
    pub async fn export_recovery_snapshot(
        &self,
        backup_password: &str,
        credentials: &dyn shellumi_core::CredentialStore,
    ) -> Result<(Vec<u8>, String), MobileVaultError> {
        if backup_password.len() > 1024
            || shellumi_core::sync::validate_vault_password(backup_password).is_err()
        {
            return Err(MobileVaultError::InvalidPassword);
        }
        if self.store.vault_id().as_str() != LEGACY_LOCAL_VAULT_ID {
            return Err(MobileVaultError::InvalidVaultId);
        }
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap_or_default()
            .as_secs();
        let snapshot = self
            .store
            .stage_drive_credential_recovery(
                &self.key,
                backup_password,
                credentials,
                &uuid::Uuid::new_v4().to_string(),
                now,
            )
            .await
            .map_err(|_| MobileVaultError::InvalidBackup)?;
        let code = snapshot
            .publication_id()
            .map_err(|_| MobileVaultError::InvalidBackup)?;
        let bytes = serde_json::to_vec(&snapshot).map_err(|_| MobileVaultError::InvalidBackup)?;
        if bytes.len() > 16 * 1024 * 1024 {
            return Err(MobileVaultError::InvalidBackup);
        }
        Ok((bytes, code))
    }

    /// Restore only to an empty default-vault destination. A trusted backup
    /// code, obtained separately from the file, anchors the publication.
    pub async fn restore_default_snapshot(
        root: &Path,
        bytes: &[u8],
        backup_password: &str,
        expected_publication: &str,
        credentials: &dyn shellumi_core::CredentialStore,
    ) -> Result<(Self, String), MobileVaultError> {
        if default_vault_state(root)? != LocalVaultState::Missing {
            return Err(MobileVaultError::AlreadyExists);
        }
        if bytes.is_empty()
            || bytes.len() > 16 * 1024 * 1024
            || backup_password.is_empty()
            || backup_password.len() > 1024
        {
            return Err(MobileVaultError::InvalidBackup);
        }
        let snapshot: shellumi_core::SyncVault =
            serde_json::from_slice(bytes).map_err(|_| MobileVaultError::InvalidBackup)?;
        let recovery = crate::DriveCredentialRecovery::from_local_snapshot(
            snapshot,
            backup_password,
            expected_publication,
        )
        .map_err(|_| MobileVaultError::InvalidBackup)?;
        let (db, manifest) = paths_for(root, &default_id());
        let code = recovery
            .install_fresh_default(&db, &manifest, credentials)
            .await
            .map_err(|_| MobileVaultError::Storage)?;
        let mut vault = Self::unlock_default(root, backup_password).await?;
        if vault
            .store
            .get_vault_context(LEGACY_LOCAL_VAULT_ID)
            .await
            .map_err(|_| MobileVaultError::Storage)?
            .is_none()
        {
            let context =
                shellumi_core::VaultContext::new(default_id(), shellumi_core::VaultLocation::Local);
            vault
                .store
                .register_vault_context("Default Vault", &context)
                .await
                .map_err(|_| MobileVaultError::Storage)?;
        }
        Ok((vault, code))
    }

    /// Download the authenticated current Drive history, not an arbitrary
    /// latest file, and stage a fresh local default vault. The transport must
    /// be scoped to the explicitly selected Drive history by the caller.
    pub async fn restore_drive_default<T: shellumi_core::sync::HttpTransport>(
        root: &Path,
        drive: &shellumi_core::sync::GoogleDriveSyncClient<T>,
        access_token: &str,
        password: &str,
    ) -> Result<(Self, String), MobileVaultError> {
        if default_vault_state(root)? != LocalVaultState::Missing {
            return Err(MobileVaultError::AlreadyExists);
        }
        if password.is_empty() || password.len() > 1024 {
            return Err(MobileVaultError::InvalidPassword);
        }
        let id = default_id();
        let snapshot = drive
            .download_current_vault(access_token, id.as_str(), password)
            .map_err(|_| MobileVaultError::InvalidBackup)?;
        let envelope = snapshot
            .key_envelope
            .as_ref()
            .ok_or(MobileVaultError::InvalidBackup)?;
        let key = VaultKey::unwrap_with_password(&id, password, envelope)
            .map_err(|_| MobileVaultError::UnlockFailed)?;
        let (db, manifest_path) = paths_for(root, &id);
        let db_dir = db.parent().ok_or(MobileVaultError::Io)?;
        let manifest_dir = manifest_path.parent().ok_or(MobileVaultError::Io)?;
        std::fs::create_dir_all(db_dir).map_err(|_| MobileVaultError::Io)?;
        std::fs::create_dir_all(manifest_dir).map_err(|_| MobileVaultError::Io)?;
        let stage = tempfile::tempdir_in(db_dir).map_err(|_| MobileVaultError::Io)?;
        let staged_db = stage.path().join("restore.db");
        let staged_manifest = stage.path().join(format!("{}.manifest.json", id.as_str()));
        let options = crate::RestoreVaultOptions {
            vault_id: &id,
            vault_name: "Default Vault",
            password,
            target_db_path: &staged_db,
            manifests_dir: stage.path(),
            cred_store: None,
            remember_in_keychain: false,
        };
        let mut restored = HostStore::restore_vault_from_sync(&snapshot, &options)
            .await
            .map_err(|_| MobileVaultError::InvalidBackup)?;
        if let Some(directory) = &snapshot.encrypted_directory {
            restored
                .import_encrypted_vault_directory(&id, Some(&key), directory)
                .await
                .map_err(|_| MobileVaultError::InvalidBackup)?;
        }
        if restored
            .get_vault_context(id.as_str())
            .await
            .map_err(|_| MobileVaultError::Storage)?
            .is_none()
        {
            let context =
                shellumi_core::VaultContext::new(id.clone(), shellumi_core::VaultLocation::Local);
            restored
                .register_vault_context("Default Vault", &context)
                .await
                .map_err(|_| MobileVaultError::Storage)?;
        }
        restored
            .checkpoint_truncate()
            .await
            .map_err(|_| MobileVaultError::Storage)?;
        drop(restored);
        let code = VaultKey::generate_recovery_code().map_err(|_| MobileVaultError::Storage)?;
        let mut manifest = VaultManifest::load_from_path(&staged_manifest)
            .map_err(|_| MobileVaultError::InvalidManifest)?;
        manifest
            .set_recovery_key(&key, &code)
            .map_err(|_| MobileVaultError::Storage)?;
        manifest
            .save_to_path(&staged_manifest)
            .map_err(|_| MobileVaultError::Io)?;
        let recovered = VaultManifest::load_from_path(&staged_manifest)
            .and_then(|manifest| manifest.unlock_with_recovery(&code))
            .map_err(|_| MobileVaultError::InvalidManifest)?;
        if recovered.expose_bytes() != key.expose_bytes() {
            return Err(MobileVaultError::InvalidManifest);
        }
        let mut verified = HostStore::open_existing_with_key(
            staged_db.to_str().ok_or(MobileVaultError::Io)?,
            Some(&recovered),
        )
        .await
        .map_err(|_| MobileVaultError::Storage)?;
        verified.set_vault_id(id);
        verified
            .build_vault_directory()
            .await
            .map_err(|_| MobileVaultError::Storage)?;
        verified
            .checkpoint_truncate()
            .await
            .map_err(|_| MobileVaultError::Storage)?;
        drop(verified);
        std::fs::OpenOptions::new()
            .write(true)
            .open(&staged_db)
            .and_then(|file| file.sync_all())
            .map_err(|_| MobileVaultError::Io)?;
        // Both destinations are create-only. Never remove a pre-existing file.
        if default_vault_state(root)? != LocalVaultState::Missing {
            return Err(MobileVaultError::AlreadyExists);
        }
        std::fs::hard_link(&staged_manifest, &manifest_path).map_err(|_| MobileVaultError::Io)?;
        if std::fs::hard_link(&staged_db, &db).is_err() {
            if same_file::is_same_file(&staged_manifest, &manifest_path).unwrap_or(false) {
                let _ = std::fs::remove_file(&manifest_path);
            }
            return Err(MobileVaultError::Io);
        }
        #[cfg(unix)]
        for dir in [db_dir, manifest_dir] {
            let _ = std::fs::File::open(dir).and_then(|file| file.sync_all());
        }
        Ok((Self::unlock_default(root, password).await?, code))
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
    async fn mobile_vault_additional_is_registered_and_independent() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path();
        let mut primary = MobileLocalVault::create_default(root, "Default", "Test-password-123!")
            .await
            .unwrap();
        let id = primary
            .create_additional(root, "Company", "Second-password-456!")
            .await
            .unwrap();
        assert!(primary
            .store()
            .get_vault_context(&id)
            .await
            .unwrap()
            .is_some());
        assert_eq!(
            additional_vault_state(root, &id),
            Ok(LocalVaultState::Ready)
        );
        assert!(matches!(
            MobileLocalVault::unlock_additional(root, &id, "Test-password-123!").await,
            Err(MobileVaultError::UnlockFailed)
        ));
        let mut other = MobileLocalVault::unlock_additional(root, &id, "Second-password-456!")
            .await
            .unwrap();
        let target = SshDestination::new("example.invalid", "admin", 22).unwrap();
        other
            .store_mut()
            .add("Company SSH", &target, None, &[], None, None)
            .await
            .unwrap();
        assert!(primary.store().list().await.unwrap().is_empty());
        assert_eq!(other.store().list().await.unwrap().len(), 1);
        assert_eq!(
            additional_vault_state(root, "../default"),
            Err(MobileVaultError::InvalidVaultId)
        );
        other.lock().await.unwrap();
        primary.lock().await.unwrap();
    }

    #[tokio::test]
    async fn mobile_vault_recovery_code_requires_password_and_rotates() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path();
        let vault = MobileLocalVault::create_default(root, "Default", "Test-password-123!")
            .await
            .unwrap();
        assert!(matches!(
            vault.generate_recovery_code(root, "wrong password"),
            Err(MobileVaultError::UnlockFailed)
        ));
        let first = vault
            .generate_recovery_code(root, "Test-password-123!")
            .unwrap();
        assert!(matches!(
            vault.generate_recovery_code(root, &first),
            Err(MobileVaultError::UnlockFailed)
        ));
        let second = vault
            .generate_recovery_code(root, "Test-password-123!")
            .unwrap();
        assert_ne!(*first, *second);
        vault.lock().await.unwrap();
        assert!(matches!(
            MobileLocalVault::unlock_default(root, &first).await,
            Err(MobileVaultError::UnlockFailed)
        ));
        let recovered = MobileLocalVault::unlock_default(root, &second)
            .await
            .unwrap();
        recovered.lock().await.unwrap();
    }

    #[tokio::test]
    async fn mobile_vault_portable_key_round_trip_and_binding() {
        use base64::{engine::general_purpose::STANDARD, Engine};
        fn push_string(out: &mut Vec<u8>, bytes: &[u8]) {
            out.extend_from_slice(&(bytes.len() as u32).to_be_bytes());
            out.extend_from_slice(bytes);
        }
        // Synthetic structurally valid encrypted container, not an operational key.
        let mut public = Vec::new();
        push_string(&mut public, b"ssh-ed25519");
        push_string(&mut public, &[7; 32]);
        let mut kdf = Vec::new();
        push_string(&mut kdf, &[2; 16]);
        kdf.extend_from_slice(&16u32.to_be_bytes());
        let mut wire = b"openssh-key-v1\0".to_vec();
        push_string(&mut wire, b"aes256-ctr");
        push_string(&mut wire, b"bcrypt");
        push_string(&mut wire, &kdf);
        wire.extend_from_slice(&1u32.to_be_bytes());
        push_string(&mut wire, &public);
        push_string(&mut wire, &[3; 96]);
        let encoded = STANDARD.encode(wire);
        let body = encoded
            .as_bytes()
            .chunks(70)
            .map(|line| std::str::from_utf8(line).unwrap())
            .collect::<Vec<_>>()
            .join("\n");
        let armored = format!(
            "-----BEGIN OPENSSH PRIVATE KEY-----\n{body}\n-----END OPENSSH PRIVATE KEY-----\n"
        )
        .into_bytes();
        let info = shellumi_core::vault_ssh_key::inspect_encrypted_ssh_key(&armored).unwrap();

        let dir = tempfile::tempdir().unwrap();
        let root = dir.path();
        let mut vault = MobileLocalVault::create_default(root, "Default", "Test-password-123!")
            .await
            .unwrap();
        assert!(vault
            .import_ssh_identity("Wrong", "admin", "SHA256:invalid", &armored)
            .await
            .is_err());
        assert!(vault.store().list_identities().await.unwrap().is_empty());
        let id = vault
            .import_ssh_identity("Encrypted key", "admin", &info.fingerprint, &armored)
            .await
            .unwrap();
        vault.lock().await.unwrap();
        let vault = MobileLocalVault::unlock_default(root, "Test-password-123!")
            .await
            .unwrap();
        assert_eq!(&*vault.read_ssh_identity(id).await.unwrap(), &armored);
        assert!(vault.read_ssh_identity(id + 1).await.is_err());
        vault.lock().await.unwrap();
    }

    #[tokio::test]
    async fn mobile_vault_local_credential_backup_restore_is_create_only() {
        let source = tempfile::tempdir().unwrap();
        let target = tempfile::tempdir().unwrap();
        let credentials = shellumi_core::EphemeralCredentialStore::new();
        let mut vault =
            MobileLocalVault::create_default(source.path(), "Default", "Test-password-123!")
                .await
                .unwrap();
        let dest = SshDestination::new("example.invalid", "admin", 22).unwrap();
        vault
            .store_mut()
            .add("Restorable host", &dest, None, &[], None, None)
            .await
            .unwrap();
        let (bytes, code) = vault
            .export_recovery_snapshot("Backup-password-123!", &credentials)
            .await
            .unwrap();
        assert!(!std::str::from_utf8(&bytes)
            .unwrap()
            .contains("Restorable host"));
        assert!(MobileLocalVault::restore_default_snapshot(
            target.path(),
            &bytes,
            "wrong password",
            &code,
            &credentials,
        )
        .await
        .is_err());
        assert_eq!(
            default_vault_state(target.path()),
            Ok(LocalVaultState::Missing)
        );
        assert!(MobileLocalVault::restore_default_snapshot(
            target.path(),
            &bytes,
            "Backup-password-123!",
            &"0".repeat(64),
            &credentials,
        )
        .await
        .is_err());
        let (restored, recovery_code) = MobileLocalVault::restore_default_snapshot(
            target.path(),
            &bytes,
            "Backup-password-123!",
            &code,
            &credentials,
        )
        .await
        .unwrap();
        assert_eq!(
            restored.store().list().await.unwrap()[0].name,
            "Restorable host"
        );
        restored.lock().await.unwrap();
        assert!(MobileLocalVault::restore_default_snapshot(
            target.path(),
            &bytes,
            "Backup-password-123!",
            &code,
            &credentials,
        )
        .await
        .is_err());
        let restored = MobileLocalVault::unlock_default(target.path(), &recovery_code)
            .await
            .unwrap();
        restored.lock().await.unwrap();
        vault.lock().await.unwrap();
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
