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
}
