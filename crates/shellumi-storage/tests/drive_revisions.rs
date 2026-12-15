#[path = "../../shellumi-core/tests/support/drive.rs"]
mod drive;
use drive::Drive;
use shellumi_core::{
    execute_cloud_vault_sync, execute_cloud_vault_sync_bound, CloudConflictResolution,
    ConflictResolutionChoice, GoogleDriveSyncClient, SyncCycleResult, SyncVault, VaultId, VaultKey,
    VaultManifest,
};
use shellumi_storage::{HostStore, RestoreVaultOptions, LEGACY_LOCAL_VAULT_ID};

const OLD: &str = "OriginalPassword123!";
const NEW: &str = "UpdatedPassword456!";

struct Device {
    temp: tempfile::TempDir,
    key: VaultKey,
    id: VaultId,
    store: HostStore,
}
impl Device {
    async fn new(id: &str) -> Self {
        let temp = tempfile::tempdir().unwrap();
        let key = VaultKey::generate().unwrap();
        let id = VaultId::new(id).unwrap();
        let manifest = VaultManifest::new(
            id.as_str().into(),
            "Vault".into(),
            key.wrap_with_argon2_params(&id, OLD, 64, 1, 1).unwrap(),
            None,
            false,
        );
        let manifests = temp.path().join("vault_manifests");
        manifest
            .save_to_path(&manifests.join(format!("{}.manifest.json", id.as_str())))
            .unwrap();
        let vaults = temp.path().join("vaults");
        std::fs::create_dir_all(&vaults).unwrap();
        let path = vaults.join(if id.as_str() == LEGACY_LOCAL_VAULT_ID {
            "default.db".into()
        } else {
            format!("{}.db", id.as_str())
        });
        let mut store = HostStore::open_with_key(path.to_str().unwrap(), Some(&key))
            .await
            .unwrap();
        store.set_vault_id(id.clone());
        store
            .add(
                "host",
                &shellumi_core::SshDestination::new("example.org", "user", 22).unwrap(),
                None,
                &[],
                None,
                None,
            )
            .await
            .unwrap();
        if id.as_str() == LEGACY_LOCAL_VAULT_ID {
            store
                .set_vault_sync_enabled(id.as_str(), true)
                .await
                .unwrap();
        }
        Self {
            temp,
            key,
            id,
            store,
        }
    }
    fn manifest_path(&self) -> std::path::PathBuf {
        self.temp.path().join(format!(
            "vault_manifests/{}.manifest.json",
            self.id.as_str()
        ))
    }
    fn rotate(&self, pwd: &str) {
        let mut manifest = VaultManifest::load_from_path(&self.manifest_path()).unwrap();
        manifest
            .change_password_with_params(&self.key, pwd, 64, 1, 1)
            .unwrap();
        manifest.save_to_path(&self.manifest_path()).unwrap();
    }
    async fn export(&mut self) -> SyncVault {
        self.store
            .export_vault_with_iterations(&hex::encode(self.key.expose_bytes()), "device", 1000)
            .await
            .unwrap()
    }
    async fn apply(&mut self, result: &SyncCycleResult) {
        if let SyncCycleResult::Success {
            report,
            merged_records,
        } = result
        {
            let snapshot = report
                .snapshot
                .as_deref()
                .expect("cloud success must carry exact authenticated snapshot");
            assert_eq!(&snapshot.records, merged_records);
            self.store
                .import_vault(&hex::encode(self.key.expose_bytes()), snapshot)
                .await
                .unwrap();
        }
    }
    async fn sync(&mut self, drive: &Drive) -> Result<SyncCycleResult, shellumi_core::SyncError> {
        let local = self.export().await;
        let result = execute_cloud_vault_sync(
            &GoogleDriveSyncClient::new(drive.clone(), "test"),
            "token",
            &local,
            &hex::encode(self.key.expose_bytes()),
            None,
        )?;
        self.apply(&result).await;
        Ok(result)
    }
    async fn restore(snapshot: &SyncVault, pwd: &str) -> Self {
        let temp = tempfile::tempdir().unwrap();
        let id = VaultId::new(&snapshot.vault_id).unwrap();
        let key = VaultKey::unwrap_with_password(&id, pwd, snapshot.key_envelope.as_ref().unwrap())
            .unwrap();
        let path = temp
            .path()
            .join("vaults")
            .join(if id.as_str() == LEGACY_LOCAL_VAULT_ID {
                "default.db".into()
            } else {
                format!("{}.db", id.as_str())
            });
        let manifests = temp.path().join("vault_manifests");
        let options = RestoreVaultOptions {
            vault_id: &id,
            vault_name: "Restored",
            password: pwd,
            target_db_path: &path,
            manifests_dir: &manifests,
            cred_store: None,
            remember_in_keychain: false,
        };
        let store = HostStore::restore_vault_from_sync(snapshot, &options)
            .await
            .unwrap();
        Self {
            temp,
            key,
            id,
            store,
        }
    }
}
fn latest(drive: &Drive, id: &str, pwd: &str) -> SyncVault {
    GoogleDriveSyncClient::new(drive.clone(), "test")
        .download_current_vault("token", id, pwd)
        .unwrap()
}

#[tokio::test]
async fn password_only_rotation_restores_on_fresh_device_without_original_secrets() {
    let drive = Drive::default();
    let mut first = Device::new(LEGACY_LOCAL_VAULT_ID).await;
    first.sync(&drive).await.unwrap();
    assert_eq!(
        first.sync(&drive).await.unwrap(),
        SyncCycleResult::AlreadySynchronized
    );
    let records = first.export().await.records;
    first.rotate(NEW);
    let result = first.sync(&drive).await.unwrap();
    assert!(matches!(result, SyncCycleResult::Success { .. }));
    let current = latest(&drive, LEGACY_LOCAL_VAULT_ID, NEW);
    assert_eq!(current.records.len(), records.len());
    assert_eq!(current.records[0].version, records[0].version);
    assert!(
        VaultKey::unwrap_with_password(&first.id, OLD, current.key_envelope.as_ref().unwrap())
            .is_err()
    );
    let rejected = tempfile::tempdir().unwrap();
    let rejected_db = rejected.path().join("vaults/default.db");
    let rejected_manifests = rejected.path().join("vault_manifests");
    let old_options = RestoreVaultOptions {
        vault_id: &first.id,
        vault_name: "Rejected",
        password: OLD,
        target_db_path: &rejected_db,
        manifests_dir: &rejected_manifests,
        cred_store: None,
        remember_in_keychain: false,
    };
    assert!(HostStore::restore_vault_from_sync(&current, &old_options)
        .await
        .is_err());
    assert!(!rejected_db.exists());
    assert!(!rejected_manifests.exists());
    // The fresh device receives only the cloud snapshot and password.
    let second = Device::restore(&current, NEW).await;
    assert_eq!(second.store.list().await.unwrap()[0].name, "host");
    assert_eq!(
        first.sync(&drive).await.unwrap(),
        SyncCycleResult::AlreadySynchronized
    );
    let state = drive.0.lock().unwrap();
    assert_eq!(
        state.files.len(),
        2,
        "password-only change must publish exactly one new immutable snapshot"
    );
    assert!(!state
        .requests
        .iter()
        .any(|r| r.method == "PATCH" || r.method == "PUT" || r.method == "DELETE"));
}

#[tokio::test]
async fn stale_device_record_update_cannot_restore_an_old_password_envelope() {
    let drive = Drive::default();
    let mut first = Device::new(LEGACY_LOCAL_VAULT_ID).await;
    first.sync(&drive).await.unwrap();
    let mut stale = Device::restore(&latest(&drive, LEGACY_LOCAL_VAULT_ID, OLD), OLD).await;
    first.rotate(NEW);
    first.sync(&drive).await.unwrap();
    stale
        .store
        .add(
            "stale-device-host",
            &shellumi_core::SshDestination::new("stale.example.org", "user", 22).unwrap(),
            None,
            &[],
            None,
            None,
        )
        .await
        .unwrap();
    stale.sync(&drive).await.unwrap();
    let current = latest(&drive, LEGACY_LOCAL_VAULT_ID, NEW);
    assert_eq!(current.records.len(), 2);
    assert!(
        VaultKey::unwrap_with_password(&first.id, OLD, current.key_envelope.as_ref().unwrap())
            .is_err()
    );
    let restored = Device::restore(&current, NEW).await;
    assert_eq!(restored.store.list().await.unwrap().len(), 2);
}

#[tokio::test]
async fn concurrent_password_changes_require_bound_explicit_resolution() {
    let drive = Drive::default();
    let mut first = Device::new(LEGACY_LOCAL_VAULT_ID).await;
    first.sync(&drive).await.unwrap();
    let mut second = Device::restore(&latest(&drive, LEGACY_LOCAL_VAULT_ID, OLD), OLD).await;
    first.rotate(NEW);
    second.rotate("OtherPassword789!");
    first.sync(&drive).await.unwrap();
    let conflict = second.sync(&drive).await.unwrap();
    let SyncCycleResult::Conflicts(views) = conflict else {
        panic!("concurrent changes silently selected an envelope")
    };
    assert!(views.iter().any(|v| v.object_id == "vault:key"));
    let resolution = CloudConflictResolution {
        context: views[0].revision_context.clone().unwrap(),
        choices: vec![ConflictResolutionChoice::KeepLocal; views.len()],
    };
    first.rotate("ThirdPassword123!");
    first.sync(&drive).await.unwrap();
    let local = second.export().await;
    let client = GoogleDriveSyncClient::new(drive.clone(), "test");
    assert!(
        execute_cloud_vault_sync_bound(
            &client,
            "token",
            &local,
            &hex::encode(second.key.expose_bytes()),
            &resolution
        )
        .is_err(),
        "stale conflict view was applied"
    );
    let SyncCycleResult::Conflicts(views) = second.sync(&drive).await.unwrap() else {
        panic!("expected refreshed conflict")
    };
    let resolution = CloudConflictResolution {
        context: views[0].revision_context.clone().unwrap(),
        choices: vec![ConflictResolutionChoice::KeepLocal; views.len()],
    };
    let local = second.export().await;
    let result = execute_cloud_vault_sync_bound(
        &client,
        "token",
        &local,
        &hex::encode(second.key.expose_bytes()),
        &resolution,
    )
    .unwrap();
    second.apply(&result).await;
    let restored = Device::restore(
        &latest(&drive, LEGACY_LOCAL_VAULT_ID, "OtherPassword789!"),
        "OtherPassword789!",
    )
    .await;
    assert_eq!(restored.store.list().await.unwrap().len(), 1);
    first.sync(&drive).await.unwrap();
    assert!(VaultManifest::load_from_path(&first.manifest_path())
        .unwrap()
        .unlock("OtherPassword789!")
        .is_ok());
}

#[tokio::test]
async fn metadata_only_changes_and_concurrent_registry_updates_are_not_silent() {
    let drive = Drive::default();
    let mut first = Device::new(LEGACY_LOCAL_VAULT_ID).await;
    first.sync(&drive).await.unwrap();
    let mut second = Device::restore(&latest(&drive, LEGACY_LOCAL_VAULT_ID, OLD), OLD).await;
    first
        .store
        .register_vault_context(
            "Renamed",
            &shellumi_core::VaultContext::new(
                first.id.clone(),
                shellumi_core::VaultLocation::Local,
            ),
        )
        .await
        .unwrap();
    first.sync(&drive).await.unwrap();
    second
        .store
        .register_vault_context(
            "Concurrent rename",
            &shellumi_core::VaultContext::new(
                second.id.clone(),
                shellumi_core::VaultLocation::Local,
            ),
        )
        .await
        .unwrap();
    let SyncCycleResult::Conflicts(views) = second.sync(&drive).await.unwrap() else {
        panic!("concurrent metadata was silently overwritten")
    };
    assert!(views.iter().any(|v| v.object_id == "vault:metadata"));
    let local = second.export().await;
    let resolution = CloudConflictResolution {
        context: views[0].revision_context.clone().unwrap(),
        choices: vec![ConflictResolutionChoice::AcceptRemote; views.len()],
    };
    let result = execute_cloud_vault_sync_bound(
        &GoogleDriveSyncClient::new(drive.clone(), "test"),
        "token",
        &local,
        &hex::encode(second.key.expose_bytes()),
        &resolution,
    )
    .unwrap();
    second.apply(&result).await;
    assert_eq!(
        second.store.list_vault_contexts().await.unwrap()[0].0,
        "Renamed"
    );
    assert_eq!(
        second.sync(&drive).await.unwrap(),
        SyncCycleResult::AlreadySynchronized
    );
}

#[tokio::test]
async fn conditional_creation_lost_ack_retries_and_tamper_checks_preserve_access() {
    let drive = Drive::default();
    let mut first = Device::new(LEGACY_LOCAL_VAULT_ID).await;
    drive.0.lock().unwrap().lose_ack = true;
    first.sync(&drive).await.unwrap();
    drive.0.lock().unwrap().page_size = 1;
    first.rotate(NEW);
    drive.0.lock().unwrap().fail_upload = true;
    assert!(first.sync(&drive).await.is_err());
    drive.0.lock().unwrap().fail_upload = false;
    first.sync(&drive).await.unwrap();
    let current = latest(&drive, LEGACY_LOCAL_VAULT_ID, NEW);
    let client = GoogleDriveSyncClient::new(drive.clone(), "test");
    let (id, original) = drive
        .0
        .lock()
        .unwrap()
        .files
        .iter()
        .find(|(_, (_, v))| v.publication_id().unwrap() == current.publication_id().unwrap())
        .map(|(id, (_, v))| (id.clone(), v.clone()))
        .unwrap();
    drive.0.lock().unwrap().reuse_id = Some(id.clone());
    client.publish_immutable("token", &current).unwrap(); // 409 + exact read-back is an idempotent create.
    let mut altered = current.clone();
    altered.updated_at += 1;
    drive.0.lock().unwrap().reuse_id = Some(id.clone());
    assert!(client.publish_immutable("token", &altered).is_err());
    assert_eq!(drive.0.lock().unwrap().files[&id].1, original);
    let mut tampered = current.clone();
    tampered.cloud_state.as_mut().unwrap().key.head = "forged".into();
    assert!(first
        .store
        .import_vault(&hex::encode(first.key.expose_bytes()), &tampered)
        .await
        .is_err());
    assert!(
        Device::restore(&current, NEW)
            .await
            .store
            .list()
            .await
            .unwrap()
            .len()
            == 1
    );
}

#[tokio::test]
async fn independent_vault_histories_and_unknown_versions_fail_closed() {
    let drive = Drive::default();
    let mut first = Device::new("first").await;
    let mut second = Device::new("second").await;
    first.sync(&drive).await.unwrap();
    second.sync(&drive).await.unwrap();
    let before = latest(&drive, "second", OLD);
    first.rotate(NEW);
    first.sync(&drive).await.unwrap();
    assert_eq!(latest(&drive, "second", OLD), before);
    assert_eq!(
        second.sync(&drive).await.unwrap(),
        SyncCycleResult::AlreadySynchronized
    );
    let mut foreign = latest(&drive, "first", NEW);
    foreign.vault_id = "second".into();
    assert!(second
        .store
        .import_vault(&hex::encode(second.key.expose_bytes()), &foreign)
        .await
        .is_err());
    let mut future = before;
    future.cloud_state.as_mut().unwrap().version = 999;
    assert!(second
        .store
        .import_vault(&hex::encode(second.key.expose_bytes()), &future)
        .await
        .is_err());
}

#[tokio::test]
async fn legacy_snapshot_upgrades_without_replacing_original_and_survives_restart() {
    let drive = Drive::default();
    let mut first = Device::new(LEGACY_LOCAL_VAULT_ID).await;
    let mut legacy = first.export().await;
    legacy.cloud_state = None;
    drive.0.lock().unwrap().files.insert(
        "legacy".into(),
        (
            shellumi_core::sync::drive_vault_filename(LEGACY_LOCAL_VAULT_ID),
            legacy.clone(),
        ),
    );
    let readable = latest(&drive, LEGACY_LOCAL_VAULT_ID, OLD);
    let mut second = Device::restore(&readable, OLD).await;
    second.sync(&drive).await.unwrap();
    assert_eq!(drive.0.lock().unwrap().files["legacy"].1, legacy);
    second.rotate(NEW);
    second.sync(&drive).await.unwrap();
    let path = second.store.db_path().unwrap().to_owned();
    let mut reopened = HostStore::open_with_key(&path, Some(&second.key))
        .await
        .unwrap();
    reopened.set_vault_id(second.id.clone());
    second.store = reopened;
    assert_eq!(
        second.sync(&drive).await.unwrap(),
        SyncCycleResult::AlreadySynchronized
    );
    assert_eq!(
        Device::restore(&latest(&drive, LEGACY_LOCAL_VAULT_ID, NEW), NEW)
            .await
            .store
            .list()
            .await
            .unwrap()
            .len(),
        1
    );
}

#[tokio::test]
async fn racing_password_publications_are_retained_and_require_resolution() {
    let drive = Drive::default();
    let mut first = Device::new(LEGACY_LOCAL_VAULT_ID).await;
    first.sync(&drive).await.unwrap();
    let original = latest(&drive, LEGACY_LOCAL_VAULT_ID, OLD);
    let mut second = Device::restore(&original, OLD).await;
    first.rotate(NEW);
    second.rotate("RacingPassword123!");
    let mut racing = second.export().await;
    shellumi_core::sync::revisions::normalize_records(
        &mut racing,
        &second.key,
        &hex::encode(second.key.expose_bytes()),
    )
    .unwrap();
    racing
        .sign_publication(&second.key, vec![original.publication_id().unwrap()])
        .unwrap();
    drive.0.lock().unwrap().race = Some(racing);
    assert!(matches!(
        first.sync(&drive).await.unwrap(),
        SyncCycleResult::Conflicts(_)
    ));
    assert_eq!(drive.0.lock().unwrap().files.len(), 3);
    let client = GoogleDriveSyncClient::new(drive.clone(), "test");
    assert!(client
        .download_current_vault("token", LEGACY_LOCAL_VAULT_ID, NEW)
        .is_err());
    let SyncCycleResult::Conflicts(views) = first.sync(&drive).await.unwrap() else {
        panic!("racing fork disappeared")
    };
    let local = first.export().await;
    let resolution = CloudConflictResolution {
        context: views[0].revision_context.clone().unwrap(),
        choices: vec![ConflictResolutionChoice::KeepLocal; views.len()],
    };
    let result = execute_cloud_vault_sync_bound(
        &client,
        "token",
        &local,
        &hex::encode(first.key.expose_bytes()),
        &resolution,
    )
    .unwrap();
    first.apply(&result).await;
    assert_eq!(drive.0.lock().unwrap().files.len(), 4);
    assert_eq!(
        Device::restore(&latest(&drive, LEGACY_LOCAL_VAULT_ID, NEW), NEW)
            .await
            .store
            .list()
            .await
            .unwrap()
            .len(),
        1
    );
}

#[tokio::test]
async fn missing_accepted_history_or_incomplete_listing_never_publishes() {
    let drive = Drive::default();
    let mut first = Device::new(LEGACY_LOCAL_VAULT_ID).await;
    first.sync(&drive).await.unwrap();
    let retained = drive.0.lock().unwrap().files.clone();
    drive.0.lock().unwrap().incomplete = true;
    assert!(first.sync(&drive).await.is_err());
    assert_eq!(drive.0.lock().unwrap().files, retained);
    drive.0.lock().unwrap().incomplete = false;
    drive.0.lock().unwrap().files.clear();
    assert!(first.sync(&drive).await.is_err());
    assert!(drive.0.lock().unwrap().files.is_empty());
    assert!(VaultManifest::load_from_path(&first.manifest_path())
        .unwrap()
        .unlock(OLD)
        .is_ok());
}

#[tokio::test]
async fn metadata_and_password_updates_do_not_duplicate_unchanged_snippets_or_tunnels() {
    let drive = Drive::default();
    let mut first = Device::new(LEGACY_LOCAL_VAULT_ID).await;
    first
        .store
        .add_snippet(&shellumi_core::Snippet::new("Command", "uptime", None, &[]).unwrap())
        .await
        .unwrap();
    first
        .store
        .add_tunnel(
            "Tunnel",
            None,
            &shellumi_core::PortForwardRule::dynamic(None, 1080).unwrap(),
            false,
        )
        .await
        .unwrap();
    first.sync(&drive).await.unwrap();
    let snippet_id = first.store.list_snippets().await.unwrap()[0].id;
    let tunnel_id = first.store.list_tunnels().await.unwrap()[0].id;
    first.rotate(NEW);
    first.sync(&drive).await.unwrap();
    first
        .store
        .register_vault_context(
            "Updated metadata",
            &shellumi_core::VaultContext::new(
                first.id.clone(),
                shellumi_core::VaultLocation::Local,
            ),
        )
        .await
        .unwrap();
    first.sync(&drive).await.unwrap();
    let snippets = first.store.list_snippets().await.unwrap();
    let tunnels = first.store.list_tunnels().await.unwrap();
    assert_eq!(snippets.len(), 1);
    assert_eq!(tunnels.len(), 1);
    assert_eq!(snippets[0].id, snippet_id);
    assert_eq!(tunnels[0].id, tunnel_id);
    assert_eq!(
        first.sync(&drive).await.unwrap(),
        SyncCycleResult::AlreadySynchronized
    );
    let second = Device::restore(&latest(&drive, LEGACY_LOCAL_VAULT_ID, NEW), NEW).await;
    assert_eq!(second.store.list_snippets().await.unwrap().len(), 1);
    assert_eq!(second.store.list_tunnels().await.unwrap().len(), 1);
}

#[tokio::test]
async fn staged_drive_recovers_nested_groups_and_passwords_on_a_fresh_device() {
    use shellumi_core::{
        sync::drive_vault_filename, AuthMethod, EphemeralCredentialStore, HostGroup, NewIdentity,
        SecretString, SshDestination, VaultCredentialStore,
    };
    use shellumi_storage::{desktop, DriveCredentialRecovery, VaultHostPasswordEdit};

    let directory = tempfile::tempdir().unwrap();
    let source_path = directory.path().join("source.db");
    let target_path = directory.path().join("target.db");
    let key = VaultKey::generate().unwrap();
    let mut source = HostStore::open_with_key(source_path.to_str().unwrap(), Some(&key))
        .await
        .unwrap();
    let vault = source.vault_id().clone();
    let source_credentials = EphemeralCredentialStore::new();
    let target_credentials = EphemeralCredentialStore::new();
    let secrets = VaultCredentialStore::new(&source_credentials, &vault);
    let password = "synthetic host credential";
    let login_password = "synthetic identity credential";
    let reference = secrets
        .store_unique("identity-password", login_password)
        .unwrap();
    let mut login = NewIdentity::new("Windows", "operator", AuthMethod::Password).unwrap();
    login.password_secret_ref = Some(reference.clone());
    let windows = source.create_identity(&login).await.unwrap();
    let ssh = source
        .create_identity(&NewIdentity::new("SSH", "operator", AuthMethod::Agent).unwrap())
        .await
        .unwrap();
    let parent = HostGroup::new("Site", None, None, &[])
        .unwrap()
        .with_identity_id(Some(ssh))
        .with_windows_identity_id(Some(windows));
    let child = HostGroup::new("Room", None, None, &[])
        .unwrap()
        .with_parent_group(Some("Site".into()));
    source.add_group(&parent).await.unwrap();
    source.add_group(&child).await.unwrap();
    let dest = SshDestination::new("rdp.example", "operator", 3389).unwrap();
    source
        .save_host_with_vault_password_and_journal_tx(
            None,
            "Desk",
            &dest,
            Some("Room"),
            &[],
            None,
            None,
            "rdp",
            Some(r#"{"vault_host_password":true,"domain":"FIXTURE"}"#),
            None,
            None,
            None,
            false,
            VaultHostPasswordEdit::Replace(&key, &SecretString::new(password.into())),
        )
        .await
        .unwrap();

    let source_graph = source.export_group_graph().await.unwrap();
    let snapshot = source
        .stage_drive_credential_recovery(&key, OLD, &source_credentials, "source", 1)
        .await
        .unwrap();
    let id = snapshot.publication_id().unwrap();
    let wire = snapshot.to_json().unwrap();
    for private_value in [password, login_password, &reference, "rdp.example"] {
        assert!(!wire.contains(private_value));
    }
    let drive = Drive::default();
    let client = GoogleDriveSyncClient::new(drive.clone(), "test-client");
    assert!(client.publish_immutable("token", &snapshot).is_err());
    assert!(drive.0.lock().unwrap().requests.is_empty());
    let seed = |file_id: &str, value: SyncVault| {
        drive.0.lock().unwrap().files.insert(
            file_id.into(),
            (drive_vault_filename(vault.as_str()), value),
        );
    };
    // The new writer is disabled. Seed the provider fixture, then read via the
    // real Drive adapter's appData listing, fetch and publication verification.
    seed("first", SyncVault::from_json(&wire).unwrap());
    let recover = |pass: &str, trusted: &str| {
        DriveCredentialRecovery::download(&client, "token", &vault, pass, trusted)
    };
    assert!(recover(NEW, &id).is_err());
    assert!(recover(OLD, &"0".repeat(64)).is_err());
    assert!(client
        .download_current_vault("token", vault.as_str(), OLD)
        .is_err());
    assert!(!target_path.exists());

    seed("extra", SyncVault::new(vault.as_str(), 0));
    assert!(recover(OLD, &id).is_err());
    drive.0.lock().unwrap().files.remove("extra");
    let mut forged = snapshot.clone();
    forged
        .staged_credential_inventory
        .as_mut()
        .unwrap()
        .ciphertext
        .clear();
    seed("first", forged);
    assert!(recover(OLD, &id).is_err());

    let mut mismatched = snapshot.clone();
    mismatched
        .records
        .retain(|record| record.entity_type != shellumi_core::SyncEntityType::Host);
    mismatched.sign_publication(&key, vec![]).unwrap();
    let mismatched_id = mismatched.publication_id().unwrap();
    seed("first", mismatched);
    assert!(recover(OLD, &mismatched_id).is_err());
    assert!(!target_path.exists());

    seed("first", snapshot);
    drop(source);
    let recovery = recover(OLD, &id).unwrap();
    assert_eq!(recovery.key().expose_bytes(), key.expose_bytes());
    let target_file = target_path.to_str().unwrap();
    let mut target = HostStore::open_with_key(target_file, Some(recovery.key()))
        .await
        .unwrap();
    recovery
        .restore_into(&mut target, &target_credentials)
        .await
        .unwrap();
    assert!(recovery
        .restore_into(&mut target, &target_credentials)
        .await
        .is_err());
    let groups = target.export_group_graph().await.unwrap();
    assert_eq!(groups.groups.len(), 2);
    for source in &source_graph.groups {
        assert!(groups.groups.contains(source));
    }
    let parent = target.get_group("Site").await.unwrap().unwrap();
    let child = target.get_group("Room").await.unwrap().unwrap();
    assert_eq!(child.parent_group.as_deref(), Some("Site"));
    let identities = target.list_identities().await.unwrap();
    assert_eq!(
        parent.identity_id,
        identities.iter().find(|i| i.name == "SSH").map(|i| i.id)
    );
    let restored_login = identities.iter().find(|i| i.name == "Windows").unwrap();
    assert_eq!(parent.windows_identity_id, Some(restored_login.id));
    let new_reference = restored_login.password_secret_ref.as_deref().unwrap();
    assert_ne!(new_reference, reference);
    assert_eq!(
        target
            .resolve_active_identity_password(
                restored_login.id,
                &restored_login.username,
                Some(recovery.key()),
            )
            .await
            .unwrap()
            .expose_secret(),
        login_password
    );
    let hosts = target.list_by_group("Room").await.unwrap();
    assert_eq!(hosts.len(), 1);
    let (_, resolved, _) = desktop::resolve_remote_desktop_auth_with_key(
        target_file,
        hosts[0].id,
        Some(LEGACY_LOCAL_VAULT_ID),
        Some(recovery.key()),
    )
    .await
    .unwrap();
    assert_eq!(resolved.as_deref(), Some(password));
    assert!(drive
        .0
        .lock()
        .unwrap()
        .requests
        .iter()
        .all(|request| { request.method == "GET" && !request.url.contains("generateIds") }));
}

#[tokio::test]
async fn named_drive_credential_backup_upload_restores_a_fresh_encrypted_database() {
    use shellumi_core::{EphemeralCredentialStore, SecretString, SshDestination};
    use shellumi_storage::{desktop, DriveCredentialRecovery, VaultHostPasswordEdit};

    let disk = tempfile::tempdir().unwrap();
    let source_path = disk.path().join("source.sqlite");
    let target_path = disk.path().join("fresh/vaults/default.db");
    let target_manifest = disk
        .path()
        .join("fresh/vault_manifests/legacy-local.manifest.json");
    let key = VaultKey::generate().unwrap();
    let mut source = HostStore::open_with_key(source_path.to_str().unwrap(), Some(&key))
        .await
        .unwrap();
    let dest = SshDestination::new("fresh.example", "user", 5900).unwrap();
    let login = "Synthetic VNC Password";
    source
        .save_host_with_vault_password_and_journal_tx(
            None,
            "Console",
            &dest,
            None,
            &[],
            None,
            None,
            "vnc",
            Some(r#"{"vault_host_password":true}"#),
            None,
            None,
            None,
            false,
            VaultHostPasswordEdit::Replace(&key, &SecretString::new(login.into())),
        )
        .await
        .unwrap();
    let vault = source.vault_id().clone();
    let drive = Drive::default();
    let client = GoogleDriveSyncClient::new(drive.clone(), "backup-client");
    let case = EphemeralCredentialStore::new();
    let backup_code = source
        .create_drive_credential_backup(&client, "token", &key, OLD, &case)
        .await
        .unwrap();
    assert_eq!(backup_code.len(), 64);
    let files = client.list_vault_files("token").unwrap();
    assert_eq!(files.len(), 1);
    assert!(files[0].name.starts_with("shellumi_recovery_v3_"));
    assert!(client.discover_cloud_vaults("token").unwrap().is_empty());
    assert!(client
        .download_current_vault("token", vault.as_str(), OLD)
        .is_err());
    assert!(
        DriveCredentialRecovery::download_backup(&client, "token", &vault, NEW, &backup_code)
            .is_err()
    );
    assert!(!target_path.exists());
    assert!(!target_manifest.exists());
    {
        let state = drive.0.lock().unwrap();
        assert_eq!(state.files.len(), 1);
        let upload = state
            .requests
            .iter()
            .find(|request| request.method == "POST")
            .unwrap();
        assert!(!upload.body_str().unwrap().contains(login));
    }
    drop(source);

    let device_two = EphemeralCredentialStore::new();
    let backup =
        DriveCredentialRecovery::download_backup(&client, "token", &vault, OLD, &backup_code)
            .unwrap();
    let code = backup
        .install_fresh_default(&target_path, &target_manifest, &device_two)
        .await
        .unwrap();
    assert!(!code.is_empty());
    let reopened = VaultManifest::load_from_path(&target_manifest).unwrap();
    assert_eq!(
        reopened.unlock(OLD).unwrap().expose_bytes(),
        key.expose_bytes()
    );
    let before = std::fs::read(&target_manifest).unwrap();
    assert!(backup
        .install_fresh_default(&target_path, &target_manifest, &device_two)
        .await
        .is_err());
    assert_eq!(std::fs::read(&target_manifest).unwrap(), before);
    let db = target_path.to_str().unwrap();
    let reloaded = HostStore::open_with_key(db, Some(backup.key()))
        .await
        .unwrap();
    let hosts = reloaded.list().await.unwrap();
    assert_eq!(hosts.len(), 1);
    assert!(!reloaded
        .is_vault_sync_enabled(vault.as_str())
        .await
        .unwrap());
    drop(reloaded);
    let (_, actual, _) = desktop::resolve_remote_desktop_auth_with_key(
        db,
        hosts[0].id,
        Some(LEGACY_LOCAL_VAULT_ID),
        Some(backup.key()),
    )
    .await
    .unwrap();
    assert_eq!(actual.as_deref(), Some(login));
}

#[tokio::test]
async fn fresh_default_drive_lineage_never_overwrites_an_existing_default_backup() {
    let drive = Drive::default();
    let mut original = Device::new(LEGACY_LOCAL_VAULT_ID).await;
    original.sync(&drive).await.unwrap();
    let legacy = GoogleDriveSyncClient::new(drive.clone(), "test");
    let first_backup = legacy
        .download_current_vault("token", LEGACY_LOCAL_VAULT_ID, OLD)
        .unwrap();

    let mut fresh = Device::new(LEGACY_LOCAL_VAULT_ID).await;
    let lineage = uuid::Uuid::new_v4();
    let mut manifest = VaultManifest::load_from_path(&fresh.manifest_path()).unwrap();
    manifest.drive_default_lineage = Some(lineage);
    manifest.save_to_path(&fresh.manifest_path()).unwrap();
    assert_eq!(
        VaultManifest::load_from_path(&fresh.manifest_path())
            .unwrap()
            .drive_default_lineage,
        Some(lineage),
    );
    let scoped =
        GoogleDriveSyncClient::new(drive.clone(), "test").with_default_lineage(Some(lineage));
    let exported = fresh.export().await;
    let pass = hex::encode(fresh.key.expose_bytes());
    let cycle = execute_cloud_vault_sync(&scoped, "token", &exported, &pass, None).unwrap();
    fresh.apply(&cycle).await;

    let backups = legacy.discover_cloud_vaults("token").unwrap();
    assert_eq!(backups.len(), 2);
    assert!(backups.iter().all(|summary| summary.is_default));
    assert!(backups
        .iter()
        .any(|summary| summary.default_lineage == Some(lineage)));
    assert!(backups
        .iter()
        .any(|summary| summary.default_lineage.is_none()));
    assert_eq!(
        legacy
            .download_current_vault("token", LEGACY_LOCAL_VAULT_ID, OLD)
            .unwrap(),
        first_backup
    );
    let new_backup = scoped
        .download_current_vault("token", LEGACY_LOCAL_VAULT_ID, OLD)
        .unwrap();
    let restored = Device::restore(&new_backup, OLD).await;
    assert_eq!(restored.key.expose_bytes(), fresh.key.expose_bytes());
    assert_ne!(restored.key.expose_bytes(), original.key.expose_bytes());

    // Restore v2 into current storage, then append v4 to the legacy backup.
    let legacy_leaf = first_backup.publication_id().unwrap();
    let reopened = Device::restore(&first_backup, OLD).await;
    assert_eq!(reopened.store.list().await.unwrap()[0].name, "host");
    let key = hex::encode(reopened.key.expose_bytes());
    let current = reopened
        .store
        .export_vault_with_passwords(&key, "restored-device", &reopened.key)
        .await
        .unwrap();
    let upgraded = shellumi_core::execute_cloud_vault_sync_checked(
        &legacy,
        "token",
        &current,
        &key,
        |candidate| {
            assert_eq!(
                candidate.cloud_state.as_ref().unwrap().base_publications,
                [legacy_leaf]
            );
            Ok(())
        },
    )
    .unwrap();
    assert!(matches!(upgraded, SyncCycleResult::Success { .. }));
    let new_legacy_head = legacy
        .download_current_vault("token", LEGACY_LOCAL_VAULT_ID, OLD)
        .unwrap();
    assert_eq!(
        new_legacy_head.schema_version,
        shellumi_core::sync::VAULT_PASSWORD_SNAPSHOT_SCHEMA
    );
    assert!(drive
        .0
        .lock()
        .unwrap()
        .files
        .values()
        .any(|(_, snapshot)| snapshot == &first_backup));
    assert_eq!(
        scoped
            .download_current_vault("token", LEGACY_LOCAL_VAULT_ID, OLD)
            .unwrap(),
        new_backup
    );

    assert!(!drive
        .0
        .lock()
        .unwrap()
        .requests
        .iter()
        .any(|r| matches!(r.method.as_str(), "PATCH" | "DELETE")));
}

#[tokio::test]
async fn drive_vault_ssh_key_sync_restores_private_material_but_not_file_keys() {
    use base64::{engine::general_purpose::STANDARD, Engine as _};
    use shellumi_core::{
        sync::VAULT_SSH_KEY_SNAPSHOT_SCHEMA, AuthMethod, NewIdentity, SyncEntityType,
    };

    fn push(output: &mut Vec<u8>, value: &[u8]) {
        output.extend((value.len() as u32).to_be_bytes());
        output.extend(value);
    }
    // A structural encrypted fixture for storage and transport. Real OpenSSH
    // authentication is exercised by the separate restored-key loopback CI.
    let mut bytes = b"openssh-key-v1\0".to_vec();
    push(&mut bytes, b"aes256-ctr");
    push(&mut bytes, b"bcrypt");
    let mut params = Vec::new();
    push(&mut params, &[2; 16]);
    params.extend(16u32.to_be_bytes());
    push(&mut bytes, &params);
    bytes.extend(1u32.to_be_bytes());
    push(
        &mut bytes,
        &shellumi_core::identity::encode_openssh_public_key("ssh-ed25519", &[7; 32]),
    );
    push(&mut bytes, &[3; 96]);
    let armor = format!(
        "-----BEGIN OPENSSH PRIVATE KEY-----\n{}\n-----END OPENSSH PRIVATE KEY-----\n",
        STANDARD
            .encode(bytes)
            .as_bytes()
            .chunks(70)
            .map(|line| std::str::from_utf8(line).unwrap())
            .collect::<Vec<_>>()
            .join("\n")
    );
    let fingerprint = shellumi_core::vault_ssh_key::inspect_encrypted_ssh_key(armor.as_bytes())
        .unwrap()
        .fingerprint;
    let drive = Drive::default();
    let mut source = Device::new(LEGACY_LOCAL_VAULT_ID).await;
    source.sync(&drive).await.unwrap(); // An existing older-format cloud vault.
    let mut target = Device::restore(&latest(&drive, LEGACY_LOCAL_VAULT_ID, OLD), OLD).await;
    let pass = hex::encode(source.key.expose_bytes());
    let private = source
        .store
        .import_encrypted_ssh_identity(
            &source.key,
            "Vault key",
            "user",
            &fingerprint,
            armor.as_bytes(),
        )
        .await
        .unwrap();
    let file_path = source.temp.path().join("device-only-file-key");
    let mut linked = NewIdentity::new(
        "File key",
        "user",
        AuthMethod::PublicKey {
            key_name: file_path.to_str().unwrap().into(),
        },
    )
    .unwrap();
    linked.key_path = Some(file_path.to_str().unwrap().into());
    source.store.create_identity(&linked).await.unwrap();
    source
        .store
        .add_full(
            "linked-host",
            &shellumi_core::SshDestination::new("link.example.test", "user", 22).unwrap(),
            None,
            &[],
            None,
            None,
            "ssh",
            None,
            Some(private),
        )
        .await
        .unwrap();
    let client = GoogleDriveSyncClient::new(drive.clone(), "test");
    let outgoing = source
        .store
        .export_vault_with_passwords(&pass, "source", &source.key)
        .await
        .unwrap();
    assert_eq!(outgoing.schema_version, VAULT_SSH_KEY_SNAPSHOT_SCHEMA);
    assert!(!outgoing
        .to_json()
        .unwrap()
        .contains("BEGIN OPENSSH PRIVATE KEY"));
    let cycle = execute_cloud_vault_sync(&client, "token", &outgoing, &pass, None).unwrap();
    source.apply(&cycle).await;
    let published = latest(&drive, LEGACY_LOCAL_VAULT_ID, OLD);
    let record = published
        .records
        .iter()
        .find(|record| {
            record.entity_type == SyncEntityType::Identity && record.object_id == "File key"
        })
        .unwrap();
    let envelope = record.envelope.as_ref().unwrap();
    let payload: serde_json::Value =
        shellumi_core::decrypt_entity(&STANDARD.encode(source.key.expose_bytes()), envelope)
            .or_else(|_| shellumi_core::decrypt_entity(&pass, envelope))
            .unwrap();
    assert!(!payload.to_string().contains("device-only-file-key"));
    assert!(payload
        .get("vault_ssh_key")
        .is_none_or(serde_json::Value::is_null));

    let baseline = target
        .store
        .export_vault_with_passwords(&pass, "target", &target.key)
        .await
        .unwrap();
    let sync = execute_cloud_vault_sync(&client, "token", &baseline, &pass, None).unwrap();
    let SyncCycleResult::Success { report, .. } = sync else {
        panic!("key must reach target");
    };
    target
        .store
        .apply_automatic_drive_snapshot(
            &pass,
            "target",
            &target.key,
            &baseline,
            report.snapshot.as_deref().unwrap(),
            || Ok(()),
        )
        .await
        .unwrap();
    let received = target
        .store
        .get_identity_by_name("Vault key")
        .await
        .unwrap()
        .unwrap();
    assert!(received.is_imported_ssh_key());
    assert_eq!(
        target
            .store
            .read_encrypted_ssh_identity(&target.key, received.id)
            .await
            .unwrap()
            .as_slice(),
        armor.as_bytes()
    );
    let host = target
        .store
        .list()
        .await
        .unwrap()
        .into_iter()
        .find(|host| host.name == "linked-host")
        .unwrap();
    assert_eq!(host.identity_id, Some(received.id));
    let received_file = target
        .store
        .get_identity_by_name("File key")
        .await
        .unwrap()
        .unwrap();
    assert!(!received_file.is_imported_ssh_key() && received_file.key_path.is_none());

    let fresh = Device::restore(&published, OLD).await;
    let identity = fresh
        .store
        .get_identity_by_name("Vault key")
        .await
        .unwrap()
        .unwrap();
    assert_eq!(
        fresh
            .store
            .read_encrypted_ssh_identity(&fresh.key, identity.id)
            .await
            .unwrap()
            .as_slice(),
        armor.as_bytes()
    );

    // Switching back to File syncs a clear, not the selected path or passphrase.
    let old = source.store.get_identity(private).await.unwrap().unwrap();
    source
        .store
        .move_vault_ssh_identity_to_file(
            &source.key,
            &old,
            file_path.to_str().unwrap(),
            armor.as_bytes(),
        )
        .await
        .unwrap();
    let outgoing = source
        .store
        .export_vault_with_passwords(&pass, "source", &source.key)
        .await
        .unwrap();
    assert_eq!(outgoing.schema_version, VAULT_SSH_KEY_SNAPSHOT_SCHEMA);
    let cycle = execute_cloud_vault_sync(&client, "token", &outgoing, &pass, None).unwrap();
    source.apply(&cycle).await;
    let baseline = target
        .store
        .export_vault_with_passwords(&pass, "target", &target.key)
        .await
        .unwrap();
    let cycle = execute_cloud_vault_sync(&client, "token", &baseline, &pass, None).unwrap();
    target.apply(&cycle).await;
    let cleared = target
        .store
        .get_identity(received.id)
        .await
        .unwrap()
        .unwrap();
    assert!(!cleared.is_imported_ssh_key() && cleared.key_path.is_none());
    assert!(target
        .store
        .read_encrypted_ssh_identity(&target.key, cleared.id)
        .await
        .is_err());
}
