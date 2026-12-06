//! Vault-scoped persistent group identifiers and portable graph reconciliation.
//! Production cloud use requires authenticated format/capability negotiation.

use super::*;
use shellumi_core::group_sync::{
    order_group_links, PortableGroup, PortableGroupGraph, GROUP_GRAPH_VERSION,
};
use std::collections::BTreeMap;
use uuid::Uuid;

fn invalid(message: impl Into<String>) -> StorageError {
    let message = message.into();
    tracing::warn!(reason = %message, "Rejected portable group graph");
    StorageError::Serialization(message)
}

fn parse_id(value: Option<String>) -> Result<Uuid, StorageError> {
    let id = value
        .as_deref()
        .and_then(|value| Uuid::parse_str(value).ok())
        .filter(|id| !id.is_nil())
        .ok_or_else(|| invalid("Missing or invalid durable group identifier."))?;
    Ok(id)
}

impl HostStore {
    /// Exercise in a detached receiver only. A runtime caller must first
    /// authenticate the winning publication and enforce its local high-water
    /// mark in the same transaction as the entire inventory import.
    #[cfg(test)]
    async fn apply_verified_drive_group_links(
        &mut self,
        snapshot: &shellumi_core::SyncVault,
        key: &shellumi_core::VaultKey,
    ) -> Result<usize, StorageError> {
        let inventory = shellumi_core::sync::drive_groups::DriveGroupInventory::open(
            snapshot,
            self.vault_id(),
            key,
        )?;
        self.connection.execute("BEGIN IMMEDIATE", ()).await?;
        let result = self
            .apply_drive_group_links_in_transaction(&inventory)
            .await;
        match result {
            Ok(count) => {
                if let Err(error) = self.connection.execute("COMMIT", ()).await {
                    let _ = self.connection.execute("ROLLBACK", ()).await;
                    return Err(error.into());
                }
                tracing::info!(
                    groups = count,
                    "Applied verified Drive group and membership stage"
                );
                Ok(count)
            }
            Err(error) => {
                let _ = self.connection.execute("ROLLBACK", ()).await;
                Err(error)
            }
        }
    }

    #[cfg(test)]
    async fn apply_drive_group_links_in_transaction(
        &self,
        inventory: &shellumi_core::sync::drive_groups::DriveGroupInventory,
    ) -> Result<usize, StorageError> {
        let tx = &self.connection;
        let vault = self.vault_id().as_str();
        // Refuse to apply memberships atop records that should already have
        // been removed by the fuller inventory reconciliation.
        for (tombstones, statement) in [
            (
                inventory.tombstoned_hosts(),
                "SELECT 1 FROM hosts WHERE vault_id = ?1 AND sync_id = ?2",
            ),
            (
                inventory.tombstoned_identities(),
                "SELECT 1 FROM identities WHERE vault_id = ?1 AND sync_id = ?2",
            ),
        ] {
            for id in tombstones {
                if tx
                    .query(statement, (vault, id.to_string()))
                    .await?
                    .next()
                    .await?
                    .is_some()
                {
                    return Err(invalid(
                        "Receiving inventory has an unapplied host or identity deletion.",
                    ));
                }
            }
        }
        let count = self
            .merge_group_graph_in_transaction(inventory.graph())
            .await?;
        let mut rows = tx
            .query(
                "SELECT name, parent_group, sync_id FROM groups WHERE vault_id = ?1",
                (vault,),
            )
            .await?;
        let mut graph = BTreeMap::<String, Option<String>>::new();
        let mut name_by_id = BTreeMap::new();
        let mut id_by_name = BTreeMap::new();
        while let Some(row) = rows.next().await? {
            let name: String = row.get(0)?;
            let id = parse_id(row.get(2)?)?;
            graph.insert(name.clone(), row.get(1)?);
            if name_by_id.insert(id, name.clone()).is_some() {
                return Err(invalid("Receiving vault has duplicate portable group IDs."));
            }
            id_by_name.insert(name, id);
        }
        drop(rows);
        for (id, link) in inventory.host_groups() {
            let group = link
                .map(|id| {
                    name_by_id
                        .get(&id)
                        .map(String::as_str)
                        .ok_or_else(|| invalid("Receiving vault is missing a host group."))
                })
                .transpose()?;
            let mut rows = tx
                .query(
                    "SELECT id FROM hosts WHERE vault_id = ?1 AND sync_id = ?2",
                    (vault, id.to_string()),
                )
                .await?;
            let row = rows
                .next()
                .await?
                .ok_or_else(|| invalid("Receiving vault is missing a synchronized host."))?;
            let local_id: i64 = row.get(0)?;
            if rows.next().await?.is_some() {
                return Err(invalid(
                    "Receiving vault has an ambiguous synchronized host.",
                ));
            }
            drop(rows);
            tx.execute(
                "UPDATE hosts SET group_name = ?1 WHERE id = ?2 AND vault_id = ?3",
                (group, local_id, vault),
            )
            .await?;
        }
        // Only explicitly tombstoned IDs can be deleted. A still-referenced
        // local group means the selected inventory is incompatible; never
        // silently detach a newer local host or child.
        for name in order_group_links(&graph)
            .map_err(invalid)?
            .into_iter()
            .rev()
        {
            let id = id_by_name[&name];
            if !inventory.tombstoned_groups().contains(&id) {
                continue;
            }
            let removed = tx.execute(
                "DELETE FROM groups WHERE vault_id = ?1 AND sync_id = ?2 AND NOT EXISTS (SELECT 1 FROM groups WHERE vault_id = ?1 AND parent_group = ?3) AND NOT EXISTS (SELECT 1 FROM hosts WHERE vault_id = ?1 AND group_name = ?3)",
                (vault, id.to_string(), name),
            ).await?;
            if removed != 1 {
                return Err(invalid("A deleted group still has a local child or host; resolve the conflict before synchronizing."));
            }
        }
        Ok(count)
    }

    /// Read the graph using durable IDs and same-vault identity sync IDs.
    /// Never serialize local numeric row IDs or credential secrets.
    pub async fn export_group_graph(&self) -> Result<PortableGroupGraph, StorageError> {
        let vault = self.host_vault_id.as_str();
        let mut rows = self
            .connection
            .query(
                "SELECT name, sync_id FROM groups WHERE vault_id = ?1",
                (vault,),
            )
            .await?;
        let mut ids = BTreeMap::new();
        while let Some(row) = rows.next().await? {
            ids.insert(row.get::<String>(0)?, parse_id(row.get(1)?)?);
        }
        drop(rows);
        let mut rows = self
            .connection
            .query(
                "SELECT id, sync_id FROM identities WHERE vault_id = ?1",
                (vault,),
            )
            .await?;
        let mut identities = BTreeMap::<i64, String>::new();
        while let Some(row) = rows.next().await? {
            if let Some(id) = row.get::<Option<String>>(1)? {
                identities.insert(row.get(0)?, id);
            }
        }
        drop(rows);
        let reference = |id: Option<i64>| -> Result<Option<String>, StorageError> {
            id.map(|id| {
                identities
                    .get(&id)
                    .filter(|id| !id.is_empty() && !id.contains(":identity:"))
                    .cloned()
                    .ok_or_else(|| invalid("Group identity requires a verified portable ID."))
            })
            .transpose()
        };
        let mut records = Vec::new();
        for group in self.list_groups().await? {
            if self
                .is_group_auth_dependency_unresolved(&group.name)
                .await?
            {
                return Err(invalid("Group has an unresolved credential dependency."));
            }
            let parent_id = group
                .parent_group
                .as_ref()
                .map(|name| {
                    ids.get(name)
                        .copied()
                        .ok_or_else(|| invalid("Missing parent group."))
                })
                .transpose()?;
            records.push(PortableGroup {
                id: ids
                    .get(&group.name)
                    .copied()
                    .ok_or_else(|| invalid("Group changed during graph export."))?,
                parent_id,
                name: group.name,
                default_username: group.default_username,
                default_port: group.default_port.map(|port| port.get()),
                tags: group.tags,
                ssh_identity_sync_id: reference(group.identity_id)?,
                windows_identity_sync_id: reference(group.windows_identity_id)?,
            });
        }
        let links = records.iter().map(|g| (g.id, g.parent_id)).collect();
        order_group_links(&links).map_err(invalid)?;
        Ok(PortableGroupGraph {
            version: GROUP_GRAPH_VERSION,
            groups: records,
        })
    }

    /// Atomically merge a verified complete graph after its identity dependencies
    /// have been installed. Missing objects are retained; deletion/tombstones
    /// require separate authorization. Name collisions fail closed.
    pub async fn merge_group_graph(
        &mut self,
        graph: &PortableGroupGraph,
    ) -> Result<usize, StorageError> {
        self.connection.execute("BEGIN IMMEDIATE", ()).await?;
        let result = self.merge_group_graph_in_transaction(graph).await;
        match result {
            Ok(count) => {
                self.connection.execute("COMMIT", ()).await?;
                tracing::info!(groups = count, "Merged portable group graph");
                Ok(count)
            }
            Err(error) => {
                let _ = self.connection.execute("ROLLBACK", ()).await;
                Err(error)
            }
        }
    }

    /// The caller owns an immediate transaction and handles rollback.
    pub(super) async fn merge_group_graph_in_transaction(
        &self,
        graph: &PortableGroupGraph,
    ) -> Result<usize, StorageError> {
        let vault = self.host_vault_id.as_str();
        let tx = &self.connection;
        let mut rows = tx
            .query(
                "SELECT id, sync_id, auth_method FROM identities WHERE vault_id = ?1",
                (vault,),
            )
            .await?;
        let mut identities = BTreeMap::new();
        let mut methods = BTreeMap::new();
        while let Some(row) = rows.next().await? {
            let id: i64 = row.get(0)?;
            if let Some(reference) = row.get::<Option<String>>(1)? {
                if !reference.is_empty() && !reference.contains(":identity:") {
                    identities.insert(reference, id);
                    let encoded: String = row.get(2)?;
                    let method: shellumi_core::AuthMethod = serde_json::from_str(&encoded)
                        .or_else(|_| shellumi_core::AuthMethod::parse(&encoded, None))
                        .map_err(|e| invalid(e.to_string()))?;
                    methods.insert(id, method);
                }
            }
        }
        drop(rows);
        let groups = graph.resolve(&identities).map_err(invalid)?;
        let incoming: BTreeMap<_, _> = graph
            .groups
            .iter()
            .map(|record| (record.name.trim(), record.id))
            .collect();
        let mut rows = tx
            .query(
                "SELECT name, sync_id FROM groups WHERE vault_id = ?1",
                (vault,),
            )
            .await?;
        let mut existing = BTreeMap::new();
        let mut names = BTreeMap::new();
        while let Some(row) = rows.next().await? {
            let name: String = row.get(0)?;
            let id = parse_id(row.get(1)?)?;
            existing.insert(id, name.clone());
            names.insert(name, id);
        }
        drop(rows);

        for group in &groups {
            let id = incoming[group.name.as_str()];
            if names.get(&group.name).is_some_and(|other| *other != id) {
                return Err(invalid(
                    "Group name belongs to a different portable object.",
                ));
            }
            for (identity, protocol) in [
                (group.identity_id, shellumi_core::ConnectionProtocol::Ssh),
                (
                    group.windows_identity_id,
                    shellumi_core::ConnectionProtocol::Rdp,
                ),
            ] {
                if let Some(identity) = identity {
                    let method = methods
                        .get(&identity)
                        .ok_or(StorageError::InvalidIdentityReference)?;
                    if !shellumi_core::ProtocolCapabilities::for_protocol(protocol)
                        .is_auth_method_compatible(method)
                    {
                        return Err(StorageError::InvalidIdentityReference);
                    }
                }
            }

            let sync_id = id.to_string();
            let tags = validated_tags(&group.tags)?;
            let port = group.default_port.map(|port| i64::from(port.get()));
            if let Some(old) = existing.get(&id) {
                tx.execute(
                    "UPDATE groups SET name = ?1, default_username = ?2, default_port = ?3, tags = ?4, identity_id = ?5, parent_group = ?6, windows_identity_id = ?7, auth_dependency_unresolved = 0, unresolved_identity_sync_id = NULL, unresolved_identity_name = NULL WHERE sync_id = ?8 AND vault_id = ?9",
                    (group.name.as_str(), group.default_username.as_deref(), port, tags.as_str(), group.identity_id, group.parent_group.as_deref(), group.windows_identity_id, sync_id.as_str(), vault),
                ).await?;
                if old != &group.name {
                    tx.execute(
                        "UPDATE hosts SET group_name = ?1 WHERE group_name = ?2 AND vault_id = ?3",
                        (group.name.as_str(), old.as_str(), vault),
                    )
                    .await?;
                    tx.execute(
                        "UPDATE groups SET parent_group = ?1 WHERE parent_group = ?2 AND vault_id = ?3",
                        (group.name.as_str(), old.as_str(), vault),
                    ).await?;
                }
            } else {
                tx.execute(
                    "INSERT INTO groups (name, default_username, default_port, tags, identity_id, parent_group, windows_identity_id, vault_id, sync_id) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9)",
                    (group.name.as_str(), group.default_username.as_deref(), port, tags.as_str(), group.identity_id, group.parent_group.as_deref(), group.windows_identity_id, vault, sync_id.as_str()),
                ).await?;
            }
        }
        let mut rows = tx
            .query(
                "SELECT name, parent_group FROM groups WHERE vault_id = ?1",
                (vault,),
            )
            .await?;
        let mut links = BTreeMap::<String, Option<String>>::new();
        while let Some(row) = rows.next().await? {
            links.insert(row.get(0)?, row.get(1)?);
        }
        drop(rows);
        order_group_links(&links).map_err(invalid)?;
        Ok(groups.len())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn graph_round_trip_preserves_ids_and_remaps_windows_identity() {
        let mut source = HostStore::open(":memory:").await.unwrap();
        let mut target = HostStore::open(":memory:").await.unwrap();
        let identity = shellumi_core::NewIdentity::new(
            "Login",
            "operator",
            shellumi_core::AuthMethod::Password,
        )
        .unwrap();
        let source_id = source.create_identity(&identity).await.unwrap();
        let dummy =
            shellumi_core::NewIdentity::new("Dummy", "dummy", shellumi_core::AuthMethod::Password)
                .unwrap();
        target.create_identity(&dummy).await.unwrap();
        let target_id = target.create_identity(&identity).await.unwrap();
        assert_ne!(source_id, target_id);
        let root = HostGroup::new("Root", None, None, &[])
            .unwrap()
            .with_identity_id(Some(source_id))
            .with_windows_identity_id(Some(source_id));
        source.add_group(&root).await.unwrap();
        let child = HostGroup::new("Child", None, None, &[])
            .unwrap()
            .with_parent_group(Some("Root".into()));
        source.add_group(&child).await.unwrap();
        let graph = source.export_group_graph().await.unwrap();
        assert!(target.merge_group_graph(&graph).await.is_err());
        assert!(target.list_groups().await.unwrap().is_empty());
        let reference = graph
            .groups
            .iter()
            .find_map(|g| g.windows_identity_sync_id.as_deref())
            .unwrap();
        target
            .connection
            .execute(
                "UPDATE identities SET sync_id = ?1 WHERE id = ?2",
                (reference, target_id),
            )
            .await
            .unwrap();
        assert_eq!(target.merge_group_graph(&graph).await.unwrap(), 2);
        let effective = target.effective_group("Child").await.unwrap().unwrap();
        assert_eq!(effective.identity_id, Some(target_id));
        assert_eq!(effective.windows_identity_id, Some(target_id));
        assert_eq!(target.export_group_graph().await.unwrap(), graph);

        let renamed = HostGroup::new("Renamed", None, None, &[])
            .unwrap()
            .with_identity_id(Some(source_id))
            .with_windows_identity_id(Some(source_id));
        source.rename_group("Root", &renamed).await.unwrap();
        let graph = source.export_group_graph().await.unwrap();
        target.merge_group_graph(&graph).await.unwrap();
        assert!(target.get_group("Root").await.unwrap().is_none());
        assert_eq!(
            target
                .get_group("Child")
                .await
                .unwrap()
                .unwrap()
                .parent_group
                .as_deref(),
            Some("Renamed")
        );
    }

    fn drive_group_fixture(
        key: &shellumi_core::VaultKey,
        parent: &str,
        host_object: Uuid,
        include_groups: bool,
    ) -> shellumi_core::SyncVault {
        use shellumi_core::{
            sync::{drive_groups, revisions},
            AuthMethod, SyncEntityType, SyncRecord,
        };
        let password = hex::encode(key.expose_bytes());
        let mut snapshot = shellumi_core::SyncVault::new(LEGACY_LOCAL_VAULT_ID, 10);
        snapshot.schema_version = drive_groups::SNAPSHOT_SCHEMA;
        let root = Uuid::from_u128(11);
        let child = Uuid::from_u128(12);
        let ssh = Uuid::from_u128(13);
        let windows = Uuid::from_u128(14);
        let revision = if include_groups { 1 } else { 2 };
        let record = |kind: SyncEntityType, id: Uuid, value: serde_json::Value| {
            let id = id.to_string();
            let env = shellumi_core::encrypt_entity_with_iterations(
                &password,
                &kind.to_string(),
                &id,
                &value,
                2_000,
            )
            .unwrap();
            SyncRecord::new(id, kind, revision, "device-a", 10, env)
        };
        snapshot.records = vec![
            record(
                SyncEntityType::Identity,
                windows,
                serde_json::json!({
                    "sync_id": windows, "auth_method": AuthMethod::Password
                }),
            ),
            record(
                SyncEntityType::Identity,
                ssh,
                serde_json::json!({
                    "sync_id": ssh, "auth_method": AuthMethod::Agent
                }),
            ),
            record(
                SyncEntityType::Host,
                host_object,
                serde_json::json!({
                    "sync_id": host_object, "protocol":"ssh", "group_sync_id": include_groups.then_some(child)
                }),
            ),
        ];
        if include_groups {
            let root_group = PortableGroup {
                id: root,
                parent_id: None,
                name: parent.into(),
                default_username: None,
                default_port: None,
                tags: vec![],
                ssh_identity_sync_id: Some(ssh.to_string()),
                windows_identity_sync_id: Some(windows.to_string()),
            };
            let child_group = PortableGroup {
                id: child,
                parent_id: Some(root),
                name: "Child".into(),
                default_username: None,
                default_port: None,
                tags: vec![],
                ssh_identity_sync_id: None,
                windows_identity_sync_id: None,
            };
            snapshot
                .records
                .extend([root_group, child_group].map(|group| {
                    record(
                        SyncEntityType::Group,
                        group.id,
                        serde_json::to_value(group).unwrap(),
                    )
                }));
        } else {
            snapshot.records.extend([root, child].map(|id| {
                SyncRecord::tombstone(id.to_string(), SyncEntityType::Group, 2, "device-a", 10)
            }));
        }
        snapshot.prepare_cloud_revision(key).unwrap();
        revisions::normalize_records(&mut snapshot, key, &password).unwrap();
        snapshot.cloud_state.as_mut().unwrap().version = drive_groups::STATE_FORMAT;
        snapshot.sign_publication(key, vec![]).unwrap();
        snapshot
    }

    async fn staged_receiver(extra: bool, host_sync_id: Uuid) -> (HostStore, i64, i64, i64) {
        use shellumi_core::{AuthMethod, NewIdentity};
        let mut store = HostStore::open(":memory:").await.unwrap();
        let dest = SshDestination::new("lab.example", "operator", 22).unwrap();
        if extra {
            let dummy = NewIdentity::new("Unrelated", "other", AuthMethod::Agent).unwrap();
            store.create_identity(&dummy).await.unwrap();
            store
                .add("Unrelated host", &dest, None, &[], None, None)
                .await
                .unwrap();
        }
        let ssh = NewIdentity::new("Portable SSH", "operator", AuthMethod::Agent).unwrap();
        let windows =
            NewIdentity::new("Portable Windows", "operator", AuthMethod::Password).unwrap();
        let ssh_id = store.create_identity(&ssh).await.unwrap();
        let windows_id = store.create_identity(&windows).await.unwrap();
        for (id, stable) in [
            (ssh_id, Uuid::from_u128(13)),
            (windows_id, Uuid::from_u128(14)),
        ] {
            store
                .connection
                .execute(
                    "UPDATE identities SET sync_id = ?1 WHERE id = ?2",
                    (stable.to_string(), id),
                )
                .await
                .unwrap();
        }
        let host_id = store
            .add("Portable host", &dest, None, &[], None, None)
            .await
            .unwrap();
        store
            .connection
            .execute(
                "UPDATE hosts SET sync_id = ?1 WHERE id = ?2",
                (host_sync_id.to_string(), host_id),
            )
            .await
            .unwrap();
        (store, ssh_id, windows_id, host_id)
    }

    #[tokio::test]
    async fn drive_v3_group_stage_maps_two_receivers_and_rolls_back_conflicts() {
        let key = shellumi_core::VaultKey::from_bytes([43; 32]);
        let host_sync_id = Uuid::from_u128(15);
        let published = drive_group_fixture(&key, "Parent", host_sync_id, true);
        let (mut a, a_ssh, a_win, a_host) = staged_receiver(false, host_sync_id).await;
        let (mut b, b_ssh, b_win, b_host) = staged_receiver(true, host_sync_id).await;
        assert_ne!((a_ssh, a_win, a_host), (b_ssh, b_win, b_host));
        // Production portable import is not switched on by the staged reader.
        assert!(a
            .import_vault(&hex::encode(key.expose_bytes()), &published)
            .await
            .is_err());
        assert!(a.list_groups().await.unwrap().is_empty());

        for (store, ssh, windows, host) in [
            (&mut a, a_ssh, a_win, a_host),
            (&mut b, b_ssh, b_win, b_host),
        ] {
            assert_eq!(
                store
                    .apply_verified_drive_group_links(&published, &key)
                    .await
                    .unwrap(),
                2
            );
            let effective = store.effective_group("Child").await.unwrap().unwrap();
            assert_eq!(effective.identity_id, Some(ssh));
            assert_eq!(effective.windows_identity_id, Some(windows));
            assert_eq!(
                store
                    .get_host(host)
                    .await
                    .unwrap()
                    .unwrap()
                    .group_name
                    .as_deref(),
                Some("Child")
            );
        }

        let invalid = drive_group_fixture(&key, "Should Roll Back", Uuid::from_u128(99), true);
        assert!(b
            .apply_verified_drive_group_links(&invalid, &key)
            .await
            .is_err());
        assert!(b.get_group("Should Roll Back").await.unwrap().is_none());
        let renamed = drive_group_fixture(&key, "Renamed", host_sync_id, true);
        b.apply_verified_drive_group_links(&renamed, &key)
            .await
            .unwrap();
        assert_eq!(
            b.get_group("Child")
                .await
                .unwrap()
                .unwrap()
                .parent_group
                .as_deref(),
            Some("Renamed")
        );
        assert_eq!(
            b.get_host(b_host)
                .await
                .unwrap()
                .unwrap()
                .group_name
                .as_deref(),
            Some("Child")
        );

        let local_child = HostGroup::new("Local child", None, None, &[])
            .unwrap()
            .with_parent_group(Some("Child".into()));
        b.add_group(&local_child).await.unwrap();
        let deleted = drive_group_fixture(&key, "Not used", host_sync_id, false);
        assert!(b
            .apply_verified_drive_group_links(&deleted, &key)
            .await
            .is_err());
        assert_eq!(
            b.get_host(b_host)
                .await
                .unwrap()
                .unwrap()
                .group_name
                .as_deref(),
            Some("Child")
        );
        b.delete_group("Local child").await.unwrap();
        b.apply_verified_drive_group_links(&deleted, &key)
            .await
            .unwrap();
        assert!(b.list_groups().await.unwrap().is_empty());
        assert!(b
            .get_host(b_host)
            .await
            .unwrap()
            .unwrap()
            .group_name
            .is_none());
    }
}
