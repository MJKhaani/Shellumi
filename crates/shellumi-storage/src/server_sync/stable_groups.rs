//! Transactional application of stable-group winners after the fenced engine
//! has staged identity upserts and host removals in the same transaction.
use crate::{HostStore, StorageError};
use shellumi_core::{
    group_sync::{PortableGroup, PortableGroupGraph, GROUP_GRAPH_VERSION},
    server::{
        group_record, ShellumiServerClient, SyncChangeItem, VaultRecordFormat, VaultResponse,
    },
    sync::HttpTransport,
};
use std::collections::{BTreeMap, BTreeSet};
use uuid::Uuid;

/// An authenticated, coalesced collection of group winners. Sequence checks,
/// server binding, and writes of non-group entities belong to the caller.
pub struct StableGroupChanges {
    upserts: BTreeMap<Uuid, PortableGroup>,
    tombstones: BTreeSet<Uuid>,
}

fn invalid(reason: &str) -> StorageError {
    tracing::warn!(reason, "Rejected fenced Server group update");
    StorageError::Serialization(reason.into())
}

impl StableGroupChanges {
    /// Authenticate all selected group rows before running any SQL. A repeated
    /// object must be resolved by the caller against its validated revision chain.
    pub fn authenticate(
        remote_vault: Uuid,
        epoch: u32,
        key: &[u8; 32],
        items: &[SyncChangeItem],
    ) -> Result<Self, StorageError> {
        let mut changes = Self {
            upserts: BTreeMap::new(),
            tombstones: BTreeSet::new(),
        };
        for item in items {
            let (id, group) = group_record::open(remote_vault, epoch, key, item)
                .map_err(StorageError::InvalidSync)?;
            if changes.upserts.contains_key(&id) || changes.tombstones.contains(&id) {
                return Err(invalid("Duplicate stable Server group winner."));
            }
            match group {
                Some(group) => {
                    changes.upserts.insert(id, group);
                }
                None => {
                    changes.tombstones.insert(id);
                }
            }
        }
        Ok(changes)
    }

    /// Update the cache using the caller's existing transaction. The caller must
    /// roll it back on any error, and advance the cursor in that transaction.
    /// Host memberships and identity tombstones must be resolved by stable ID,
    /// not by names from the wire. This adapter never silently detaches a link.
    /// Capture memberships affected by tombstones before this call. Apply
    /// identity deletes only after the surviving graph is installed.
    pub async fn apply_in_transaction(self, store: &HostStore) -> Result<(), StorageError> {
        let vault = store.vault_id().as_str();
        let previous = store.export_group_graph().await?;
        let previous: BTreeMap<_, _> = previous
            .groups
            .into_iter()
            .map(|group| (group.id, group))
            .collect();
        let mut next = previous.clone();
        for id in &self.tombstones {
            next.remove(id);
        }
        next.extend(self.upserts);
        let graph = PortableGroupGraph {
            version: GROUP_GRAPH_VERSION,
            groups: next.into_values().collect(),
        };
        store.merge_group_graph_in_transaction(&graph).await?;

        // Remove children first. SQL checks local references as a backstop
        // against stale/missing membership or unrelated concurrent writes.
        let mut removed: BTreeSet<_> = self
            .tombstones
            .into_iter()
            .filter(|id| previous.contains_key(id))
            .collect();
        while !removed.is_empty() {
            let leaves: Vec<_> = removed
                .iter()
                .filter(|id| {
                    !removed
                        .iter()
                        .any(|child| previous[child].parent_id.as_ref() == Some(*id))
                })
                .copied()
                .collect();
            if leaves.is_empty() {
                return Err(invalid("Cannot remove an invalid local group graph."));
            }
            for id in leaves {
                let count = store
                    .connection
                    .execute(
                        "DELETE FROM groups WHERE vault_id = ?1 AND sync_id = ?2
                         AND NOT EXISTS (SELECT 1 FROM hosts h WHERE h.vault_id = ?1 AND h.group_name = groups.name)
                         AND NOT EXISTS (SELECT 1 FROM groups child WHERE child.vault_id = ?1 AND child.parent_group = groups.name)",
                        (vault, id.to_string()),
                    )
                    .await?;
                if count != 1 {
                    return Err(invalid(
                        "Stable Server group deletion would leave an unresolved host or child.",
                    ));
                }
                removed.remove(&id);
            }
        }
        tracing::debug!(
            group_count = graph.groups.len(),
            "Applied stable Server group projection"
        );
        Ok(())
    }
}

const MAX_GROUP_DELTA: u64 = 4_096;

fn pull_changes<T: HttpTransport>(
    client: &ShellumiServerClient<T>,
    vault: &VaultResponse,
    expected_vault: Uuid,
    epoch: u32,
    key: &[u8; 32],
    since: u64,
) -> Result<StableGroupChanges, StorageError> {
    if vault.record_format != VaultRecordFormat::StableGroupGraphV1
        || vault.vault_id != expected_vault
        || vault.active_key_epoch != epoch
        || epoch == 0
        || !(since..=since.saturating_add(MAX_GROUP_DELTA)).contains(&vault.server_sequence)
    {
        return Err(invalid(
            "Unsupported or inconsistent fenced Server group history.",
        ));
    }
    let target = vault.server_sequence;
    let mut consumed = since;
    let mut winners = BTreeMap::<Uuid, (u64, Option<PortableGroup>)>::new();
    while consumed < target {
        let limit = (target - consumed).min(500) as usize;
        let cursor = format!("seq:{consumed}");
        let page = client
            .fetch_changes_for_vault(vault, Some(consumed), Some(&cursor), Some(limit))
            .map_err(|_| invalid("Fenced Server group feed is unavailable; cursor retained."))?;
        if page.vault_id != expected_vault
            || page.latest_sequence < target
            || page.records.is_empty()
            || page.records.len() > limit
        {
            return Err(invalid("Invalid fenced Server group feed page."));
        }
        let last = consumed + page.records.len() as u64;
        if page.next_cursor != format!("seq:{last}")
            || page.has_more != (last < page.latest_sequence)
        {
            return Err(invalid("Inconsistent fenced Server group cursor."));
        }
        for item in page.records {
            consumed += 1;
            if item.sequence != consumed {
                return Err(invalid("Gap in fenced Server group changes."));
            }
            let (id, group) = group_record::open(expected_vault, epoch, key, &item)
                .map_err(StorageError::InvalidSync)?;
            if winners
                .get(&id)
                .is_some_and(|(rev, _)| rev.checked_add(1) != Some(item.revision))
            {
                return Err(invalid("Noncontiguous fenced Server group revision."));
            }
            winners.insert(id, (item.revision, group));
        }
    }
    let mut changes = StableGroupChanges {
        upserts: BTreeMap::new(),
        tombstones: BTreeSet::new(),
    };
    for (id, (_, group)) in winners {
        match group {
            Some(group) => {
                changes.upserts.insert(id, group);
            }
            None => {
                changes.tombstones.insert(id);
            }
        }
    }
    Ok(changes)
}

/// Verify registry, membership and enrolled device authority immediately
/// before applying a fenced group-only feed. This is not a fallback for the
/// legacy engine or for a vault with host/identity records.
pub async fn pull_authorized_group_only_cache<T: HttpTransport>(
    registry: &HostStore,
    store: &mut HostStore,
    binding: &super::VerifiedRemoteVaultBinding,
    client: &ShellumiServerClient<T>,
    credentials: &dyn shellumi_core::CredentialStore,
) -> Result<u64, StorageError> {
    let access = super::shared_credentials::resolve_fenced_vault_access(
        registry,
        store,
        binding,
        client,
        credentials,
    )
    .await?;
    let vault = client
        .get_vault(access.vault_id())
        .map_err(super::enrollment_network_error)?;
    if vault.role.parse::<shellumi_core::TeamRole>().ok() != Some(access.role()) {
        return Err(invalid("Fenced vault role changed before group pull."));
    }
    pull_group_only_cache(
        store,
        client,
        &vault,
        access.vault_id(),
        access.epoch(),
        access.key(),
    )
    .await
}

/// Group-only fenced pull primitive. The caller must hold verified read access
/// for this exact remote vault and must not expose editing on this cache.
/// A non-group record, a stale epoch, a conflict, or an expired feed leaves
/// both the cache and checkpoint untouched. No snapshot fallback is attempted.
pub async fn pull_group_only_cache<T: HttpTransport>(
    store: &mut HostStore,
    client: &ShellumiServerClient<T>,
    vault: &VaultResponse,
    expected_vault: Uuid,
    epoch: u32,
    key: &[u8; 32],
) -> Result<u64, StorageError> {
    use super::{current_timestamp, VaultSyncStateRecord};
    const STATUS: &str = "fenced_group_pull";
    let local_vault = store.vault_id().as_str().to_owned();
    let state = store.get_vault_sync_state(&local_vault).await?;
    let since = if let Some(ref state) = state {
        if state.status != STATUS
            || state.active_key_epoch != epoch
            || state.last_cursor.as_deref()
                != Some(format!("seq:{}", state.server_sequence).as_str())
        {
            return Err(invalid(
                "Group pull cannot reuse an unrelated or stale checkpoint.",
            ));
        }
        state.server_sequence
    } else {
        0
    };
    if vault.server_sequence > i64::MAX as u64 {
        return Err(invalid("Invalid fenced Server sequence."));
    }
    let changes = pull_changes(client, vault, expected_vault, epoch, key, since)?;
    store.connection.execute("BEGIN IMMEDIATE", ()).await?;
    let result = async {
        if store.get_vault_sync_state(&local_vault).await? != state
            || !store.get_pending_mutations(&local_vault).await?.is_empty()
            || (state.is_none() && !store.list_groups().await?.is_empty())
        {
            return Err(invalid("Local Server cache changed during the group pull."));
        }
        changes.apply_in_transaction(store).await?;
        let server_sequence = vault.server_sequence;
        store
            .save_vault_sync_state(&VaultSyncStateRecord {
                vault_id: local_vault,
                server_sequence,
                last_cursor: Some(format!("seq:{server_sequence}")),
                last_synced_at: Some(current_timestamp()),
                status: STATUS.into(),
                error_message: None,
                active_key_epoch: epoch,
                conflicted_object_id: None,
                conflict_details: None,
            })
            .await?;
        Ok(server_sequence)
    }
    .await;
    match result {
        Ok(sequence) => match store.connection.execute("COMMIT", ()).await {
            Ok(_) => Ok(sequence),
            Err(error) => {
                store.connection.execute("ROLLBACK", ()).await?;
                Err(error.into())
            }
        },
        Err(error) => {
            store.connection.execute("ROLLBACK", ()).await?;
            Err(error)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use shellumi_core::{AuthMethod, HostGroup, NewIdentity};

    struct Feed {
        vault: Uuid,
        key: [u8; 32],
    }

    impl Feed {
        fn item(&self, group: &PortableGroup, deleted: bool) -> SyncChangeItem {
            SyncChangeItem {
                sequence: 1,
                object_id: group.id.to_string(),
                entity_type: group_record::GROUP_ENTITY_TYPE.into(),
                revision: 1,
                deleted,
                author_device_id: Uuid::new_v4(),
                encrypted_envelope: (!deleted)
                    .then(|| group_record::seal(self.vault, 2, &self.key, group).unwrap()),
                updated_at: 0,
            }
        }

        async fn apply(
            &self,
            store: &HostStore,
            items: &[SyncChangeItem],
        ) -> Result<(), StorageError> {
            let changes = StableGroupChanges::authenticate(self.vault, 2, &self.key, items)?;
            store.connection.execute("BEGIN IMMEDIATE", ()).await?;
            match changes.apply_in_transaction(store).await {
                Ok(()) => {
                    store.connection.execute("COMMIT", ()).await?;
                    Ok(())
                }
                Err(error) => {
                    store.connection.execute("ROLLBACK", ()).await?;
                    Err(error)
                }
            }
        }
    }

    #[tokio::test]
    async fn fenced_records_preserve_nesting_and_identity_and_reject_destructive_pull() {
        let mut source = HostStore::open(":memory:").await.unwrap();
        let mut target = HostStore::open(":memory:").await.unwrap();
        let identity = NewIdentity::new("Operations", "operator", AuthMethod::Password).unwrap();
        let source_id = source.create_identity(&identity).await.unwrap();
        target
            .create_identity(&NewIdentity::new("Other", "other", AuthMethod::Password).unwrap())
            .await
            .unwrap();
        let target_id = target.create_identity(&identity).await.unwrap();
        assert_ne!(source_id, target_id);
        source
            .add_group(
                &HostGroup::new("Parent", None, None, &[])
                    .unwrap()
                    .with_identity_id(Some(source_id))
                    .with_windows_identity_id(Some(source_id)),
            )
            .await
            .unwrap();
        source
            .add_group(
                &HostGroup::new("Child", None, None, &[])
                    .unwrap()
                    .with_parent_group(Some("Parent".into())),
            )
            .await
            .unwrap();
        let graph = source.export_group_graph().await.unwrap();
        let parent = graph
            .groups
            .iter()
            .find(|group| group.name == "Parent")
            .unwrap();
        let child = graph
            .groups
            .iter()
            .find(|group| group.name == "Child")
            .unwrap();
        let feed = Feed {
            vault: Uuid::new_v4(),
            key: [7; 32],
        };
        let records = [feed.item(child, false), feed.item(parent, false)];
        assert!(feed.apply(&target, &records).await.is_err());
        assert!(target.list_groups().await.unwrap().is_empty());
        target
            .connection
            .execute(
                "UPDATE identities SET sync_id = ?1 WHERE id = ?2",
                (parent.ssh_identity_sync_id.as_deref().unwrap(), target_id),
            )
            .await
            .unwrap();
        feed.apply(&target, &records).await.unwrap();
        let effective = target.effective_group("Child").await.unwrap().unwrap();
        assert_eq!(
            (effective.identity_id, effective.windows_identity_id),
            (Some(target_id), Some(target_id))
        );
        assert!(StableGroupChanges::authenticate(Uuid::new_v4(), 2, &feed.key, &records).is_err());
        assert!(StableGroupChanges::authenticate(feed.vault, 1, &feed.key, &records).is_err());
        assert!(StableGroupChanges::authenticate(feed.vault, 2, &[6; 32], &records).is_err());
        let preview = target.export_group_graph().await.unwrap();
        assert!(feed
            .apply(&target, &[feed.item(parent, true)])
            .await
            .is_err());
        assert_eq!(target.export_group_graph().await.unwrap(), preview);
        feed.apply(&target, &[feed.item(parent, true), feed.item(child, true)])
            .await
            .unwrap();
        assert!(target.list_groups().await.unwrap().is_empty());
    }

    #[tokio::test]
    async fn group_pull_consumes_partial_pages_and_never_checkpoints_an_invalid_page() {
        use shellumi_core::{
            server::ChangeFeedResponse,
            sync::{HttpRequest, HttpResponse, SyncError},
        };
        use std::{collections::VecDeque, sync::Mutex};

        struct Transport(Mutex<VecDeque<(u64, ChangeFeedResponse)>>);
        impl HttpTransport for Transport {
            fn send(&self, request: HttpRequest) -> Result<HttpResponse, SyncError> {
                let (since, page) = self.0.lock().unwrap().pop_front().unwrap();
                assert!(request
                    .url
                    .contains(&format!("since={since}&cursor=seq:{since}")));
                assert!(request.headers.iter().any(|(key, value)| {
                    key == "X-Shellumi-Record-Format" && value == "stable_group_graph_v1"
                }));
                Ok(HttpResponse::new(200, serde_json::to_vec(&page).unwrap()))
            }
        }

        let feed = Feed {
            vault: Uuid::new_v4(),
            key: [15; 32],
        };
        let mut source = HostStore::open(":memory:").await.unwrap();
        source
            .add_group(&HostGroup::new("Root", None, None, &[]).unwrap())
            .await
            .unwrap();
        let root = source
            .export_group_graph()
            .await
            .unwrap()
            .groups
            .pop()
            .unwrap();
        let mut renamed = root.clone();
        renamed.name = "Renamed".into();
        let first = feed.item(&root, false);
        let second = SyncChangeItem {
            sequence: 2,
            revision: 2,
            ..feed.item(&renamed, false)
        };
        let page = |cursor, records| ChangeFeedResponse {
            vault_id: feed.vault,
            latest_sequence: 2,
            next_cursor: format!("seq:{cursor}"),
            has_more: cursor < 2,
            records,
        };
        let mut vault = VaultResponse {
            vault_id: feed.vault,
            tenant_id: Uuid::new_v4(),
            owner_id: Uuid::new_v4(),
            vault_type: "team".into(),
            record_format: VaultRecordFormat::StableGroupGraphV1,
            encrypted_name: None,
            active_key_epoch: 2,
            server_sequence: 2,
            role: "viewer".into(),
            created_at: 0,
            updated_at: 0,
        };
        let client_for = |pages| {
            let mut client = ShellumiServerClient::with_transport(
                "https://fixture.invalid",
                Transport(Mutex::new(pages)),
            );
            client.set_token("fixture-token");
            client.set_device_id(Uuid::new_v4());
            client
        };
        let mut store = HostStore::open(":memory:").await.unwrap();
        let gap = SyncChangeItem {
            sequence: 3,
            ..second.clone()
        };
        let client = client_for(VecDeque::from([
            (0, page(1, vec![first.clone()])),
            (1, page(2, vec![gap])),
        ]));
        assert!(
            pull_group_only_cache(&mut store, &client, &vault, feed.vault, 2, &feed.key)
                .await
                .is_err()
        );
        assert!(store.list_groups().await.unwrap().is_empty());
        let vault_id = store.vault_id().as_str().to_owned();
        assert!(store
            .get_vault_sync_state(&vault_id)
            .await
            .unwrap()
            .is_none());

        let client = client_for(VecDeque::from([
            (0, page(1, vec![first])),
            (1, page(2, vec![second])),
        ]));
        assert_eq!(
            pull_group_only_cache(&mut store, &client, &vault, feed.vault, 2, &feed.key)
                .await
                .unwrap(),
            2
        );
        assert!(store.get_group("Renamed").await.unwrap().is_some());
        assert!(store.get_group("Root").await.unwrap().is_none());

        vault.server_sequence = 3;
        let mut unrelated = feed.item(&renamed, false);
        unrelated.sequence = 3;
        unrelated.entity_type = "host".into();
        let changed = ChangeFeedResponse {
            latest_sequence: 3,
            next_cursor: "seq:3".into(),
            has_more: false,
            records: vec![unrelated],
            vault_id: feed.vault,
        };
        let client = client_for(VecDeque::from([(2, changed)]));
        assert!(
            pull_group_only_cache(&mut store, &client, &vault, feed.vault, 2, &feed.key)
                .await
                .is_err()
        );
        let saved = store
            .get_vault_sync_state(&vault_id)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(saved.server_sequence, 2);
        assert_eq!(saved.last_cursor.as_deref(), Some("seq:2"));
        assert!(store.get_group("Renamed").await.unwrap().is_some());
    }
}
