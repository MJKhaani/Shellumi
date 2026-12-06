use super::*;
use crate::sync::{encrypt_entity_with_iterations, revisions, SyncRecord};
use serde::Serialize;

const ROOT: Uuid = Uuid::from_u128(1);
const CHILD: Uuid = Uuid::from_u128(2);
const SSH_ID: Uuid = Uuid::from_u128(3);
const RDP_ID: Uuid = Uuid::from_u128(4);
const HOST_ID: Uuid = Uuid::from_u128(5);

fn fixture_key() -> VaultKey {
    VaultKey::from_bytes([41; 32])
}

fn record(kind: SyncEntityType, id: Uuid, payload: &impl Serialize) -> SyncRecord {
    let id = id.to_string();
    let pass = hex::encode(fixture_key().expose_bytes());
    let envelope =
        encrypt_entity_with_iterations(&pass, &kind.to_string(), &id, payload, 2_000).unwrap();
    SyncRecord::new(id, kind, 1, "fixture-device-a", 10, envelope)
}

fn group(id: Uuid, name: &str, parent_id: Option<Uuid>) -> PortableGroup {
    PortableGroup {
        id,
        parent_id,
        name: name.into(),
        default_username: None,
        default_port: None,
        tags: vec![],
        ssh_identity_sync_id: None,
        windows_identity_sync_id: None,
    }
}

fn records(parent_name: &str) -> Vec<SyncRecord> {
    let mut root = group(ROOT, parent_name, None);
    root.ssh_identity_sync_id = Some(SSH_ID.to_string());
    root.windows_identity_sync_id = Some(RDP_ID.to_string());
    vec![
        record(
            SyncEntityType::Group,
            CHILD,
            &group(CHILD, "Child", Some(ROOT)),
        ),
        record(
            SyncEntityType::Host,
            HOST_ID,
            &serde_json::json!({
                "sync_id": HOST_ID, "protocol": "rdp",
                "group_sync_id": CHILD, "identity_sync_id": RDP_ID
            }),
        ),
        record(SyncEntityType::Group, ROOT, &root),
        record(
            SyncEntityType::Identity,
            RDP_ID,
            &serde_json::json!({
                "sync_id": RDP_ID, "auth_method": AuthMethod::Password
            }),
        ),
        record(
            SyncEntityType::Identity,
            SSH_ID,
            &serde_json::json!({
                "sync_id": SSH_ID, "auth_method": AuthMethod::Agent
            }),
        ),
    ]
}

fn snapshot(records: Vec<SyncRecord>) -> SyncVault {
    let mut vault = SyncVault::new("graph-fixture", 10);
    vault.schema_version = SNAPSHOT_SCHEMA;
    vault.records = records;
    let key = fixture_key();
    let pass = hex::encode(key.expose_bytes());
    vault.prepare_cloud_revision(&key).unwrap();
    revisions::normalize_records(&mut vault, &key, &pass).unwrap();
    vault.cloud_state.as_mut().unwrap().version = STATE_FORMAT;
    vault.sign_publication(&key, vec![]).unwrap();
    vault
}

fn open(snapshot: &SyncVault) -> Result<DriveGroupInventory, SyncError> {
    DriveGroupInventory::open(
        snapshot,
        &VaultId::new("graph-fixture").unwrap(),
        &fixture_key(),
    )
}

#[test]
fn authenticated_graph_resolves_both_identity_roles_and_stable_host_membership_on_two_receivers() {
    let publication = snapshot(records("Parent"));
    // Signed outer state, not just the unauthenticated schema in a downloaded
    // filename, makes an old Drive engine reject this publication.
    assert!(publication.validate_drive_format().is_err());
    assert!(publication
        .validate_cloud_revision(&fixture_key(), true)
        .is_err());
    let roundtrip = SyncVault::from_json(&publication.to_json().unwrap()).unwrap();
    let before = open(&roundtrip).unwrap();

    let on_a = BTreeMap::from([(SSH_ID.to_string(), 10), (RDP_ID.to_string(), 11)]);
    let on_b = BTreeMap::from([(SSH_ID.to_string(), 101), (RDP_ID.to_string(), 110)]);
    let groups_a = before.resolve_groups(&on_a).unwrap();
    let groups_b = before.resolve_groups(&on_b).unwrap();
    assert_eq!(groups_a[0].windows_identity_id, Some(11));
    assert_eq!(groups_b[0].identity_id, Some(101));
    assert_eq!(groups_b[0].windows_identity_id, Some(110));
    assert_eq!(groups_b[1].parent_group.as_deref(), Some("Parent"));
    assert_eq!(before.host_groups()[&HOST_ID], Some(CHILD));
    let after = open(&snapshot(records("Renamed"))).unwrap();
    assert_eq!(after.host_groups(), before.host_groups());
    assert_eq!(
        after.resolve_groups(&on_b).unwrap()[1]
            .parent_group
            .as_deref(),
        Some("Renamed")
    );
}

#[test]
fn rejects_tombstone_conflicts_and_dangling_group_membership() {
    let tombstone =
        |kind, id: Uuid| SyncRecord::tombstone(id.to_string(), kind, 2, "fixture-device-b", 20);
    let deleted_root = tombstone(SyncEntityType::Group, ROOT);
    let mut duplicate = records("Parent");
    duplicate.push(deleted_root.clone());
    assert!(open(&snapshot(duplicate)).is_err());

    let groups_without_root = records("Parent")
        .into_iter()
        .filter(|item| item.object_id != ROOT.to_string())
        .chain([deleted_root.clone()])
        .collect();
    assert!(open(&snapshot(groups_without_root)).is_err());

    let valid_tombstones = vec![
        deleted_root,
        tombstone(SyncEntityType::Group, CHILD),
        tombstone(SyncEntityType::Host, HOST_ID),
        tombstone(SyncEntityType::Identity, RDP_ID),
    ];
    let accepted = open(&snapshot(valid_tombstones)).unwrap();
    assert!(accepted.graph().groups.is_empty());
    assert_eq!(accepted.tombstoned_groups(), &BTreeSet::from([ROOT, CHILD]));
    assert_eq!(accepted.tombstoned_hosts(), &BTreeSet::from([HOST_ID]));
    assert_eq!(accepted.tombstoned_identities(), &BTreeSet::from([RDP_ID]));
}

#[test]
fn rejects_wrong_vault_key_unstable_membership_and_protocol_role() {
    let good = snapshot(records("Parent"));
    assert!(DriveGroupInventory::open(
        &good,
        &VaultId::new("not-our-vault").unwrap(),
        &fixture_key()
    )
    .is_err());
    assert!(DriveGroupInventory::open(
        &good,
        &VaultId::new("graph-fixture").unwrap(),
        &VaultKey::from_bytes([3; 32])
    )
    .is_err());
    let mut malformed = records("Parent");
    malformed[1] = record(
        SyncEntityType::Host,
        HOST_ID,
        &serde_json::json!({
            "sync_id": HOST_ID, "protocol": "rdp", "group_name":"Child"
        }),
    );
    assert!(open(&snapshot(malformed)).is_err());
    let mut wrong_role = records("Parent");
    wrong_role[3] = record(
        SyncEntityType::Identity,
        RDP_ID,
        &serde_json::json!({
            "sync_id": RDP_ID, "auth_method": AuthMethod::Agent
        }),
    );
    assert!(open(&snapshot(wrong_role)).is_err());

    let mut fenced = good.clone();
    fenced.cloud_state.as_mut().unwrap().version = 1;
    assert!(open(&fenced).is_err());
    let mut misbound = good.clone();
    misbound.records[0].object_id = Uuid::from_u128(55).to_string();
    misbound.sign_publication(&fixture_key(), vec![]).unwrap();
    assert!(open(&misbound).is_err());
}
