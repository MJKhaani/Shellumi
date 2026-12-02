//! Versioned, vault-scoped group graph and portable credential references.
//! The wire model is not enabled for mixed-version clients until negotiated.

use crate::HostGroup;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};

pub const GROUP_GRAPH_VERSION: u32 = 1;
pub const MAX_GROUP_DEPTH: usize = 64;

/// Validate the complete graph, including descendants affected by a reparent.
/// Return a deterministic parent-before-child ordering.
pub fn order_group_links<K: Ord + Clone>(links: &BTreeMap<K, Option<K>>) -> Result<Vec<K>, String> {
    let mut ordered = Vec::with_capacity(links.len());
    for id in links.keys() {
        let mut current = id;
        let mut visited = BTreeSet::new();
        loop {
            if !visited.insert(current) {
                return Err("Group hierarchy contains a cycle.".into());
            }
            if visited.len() > MAX_GROUP_DEPTH {
                return Err("Group hierarchy exceeds 64 levels.".into());
            }
            match links.get(current) {
                Some(Some(parent)) => current = parent,
                Some(None) => break,
                None => return Err("Group hierarchy contains a missing parent.".into()),
            }
        }
        ordered.push((visited.len(), id.clone()));
    }
    ordered.sort();
    Ok(ordered.into_iter().map(|(_, id)| id).collect())
}

/// One portable group. Identity references are immutable synchronization IDs,
/// never local database row IDs or credential secrets.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PortableGroup {
    pub id: uuid::Uuid,
    pub parent_id: Option<uuid::Uuid>,
    pub name: String,
    pub default_username: Option<String>,
    pub default_port: Option<u16>,
    pub tags: Vec<String>,
    pub ssh_identity_sync_id: Option<String>,
    pub windows_identity_sync_id: Option<String>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PortableGroupGraph {
    pub version: u32,
    pub groups: Vec<PortableGroup>,
}

impl PortableGroupGraph {
    /// Resolve an entire authenticated snapshot against identities from the
    /// same vault, after identity import and before applying any group writes.
    pub fn resolve(&self, identities: &BTreeMap<String, i64>) -> Result<Vec<HostGroup>, String> {
        if self.version != GROUP_GRAPH_VERSION {
            return Err("Unsupported group graph version.".into());
        }
        let mut names = BTreeSet::new();
        let mut links = BTreeMap::new();
        let mut by_id = BTreeMap::new();
        for group in &self.groups {
            if group.id.is_nil() || !names.insert(group.name.trim()) {
                return Err("Invalid group ID or duplicate group name.".into());
            }
            if by_id.insert(group.id, group).is_some() {
                return Err("Duplicate group ID.".into());
            }
            links.insert(group.id, group.parent_id);
        }
        let order = order_group_links(&links)?;
        let resolve_identity = |reference: &Option<String>| -> Result<Option<i64>, String> {
            reference
                .as_ref()
                .map(|id| {
                    identities
                        .get(id)
                        .copied()
                        .filter(|id| *id > 0)
                        .ok_or_else(|| "Unresolved group identity dependency.".into())
                })
                .transpose()
        };
        order
            .into_iter()
            .map(|id| {
                let record = by_id[&id];
                let parent = record
                    .parent_id
                    .map(|id| by_id[&id].name.trim().to_owned());
                HostGroup::new(
                    &record.name,
                    record.default_username.as_deref(),
                    record.default_port,
                    &record.tags,
                )
                .map_err(|error| error.to_string())
                .map(|group| group.with_parent_group(parent))
                .and_then(|group| {
                    Ok(group
                        .with_identity_id(resolve_identity(&record.ssh_identity_sync_id)?)
                        .with_windows_identity_id(resolve_identity(
                            &record.windows_identity_sync_id,
                        )?))
                })
            })
            .collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn record(id: u128, parent: Option<u128>, name: &str) -> PortableGroup {
        PortableGroup {
            id: uuid::Uuid::from_u128(id),
            parent_id: parent.map(uuid::Uuid::from_u128),
            name: name.into(),
            default_username: None,
            default_port: None,
            tags: vec![],
            ssh_identity_sync_id: None,
            windows_identity_sync_id: None,
        }
    }

    #[test]
    fn resolves_out_of_order_graph_and_remaps_both_identity_slots() {
        let mut root = record(2, None, "Root");
        root.ssh_identity_sync_id = Some("ssh-id".into());
        root.windows_identity_sync_id = Some("rdp-id".into());
        let graph = PortableGroupGraph {
            version: GROUP_GRAPH_VERSION,
            groups: vec![record(1, Some(2), "Child"), root],
        };
        let first = BTreeMap::from([("ssh-id".into(), 10), ("rdp-id".into(), 11)]);
        let second = BTreeMap::from([("ssh-id".into(), 101), ("rdp-id".into(), 110)]);
        let a = graph.resolve(&first).unwrap();
        let b = graph.resolve(&second).unwrap();
        assert_eq!(a[0].name, "Root");
        assert_eq!(b[0].identity_id, Some(101));
        assert_eq!(b[0].windows_identity_id, Some(110));
        assert_eq!(a[1].parent_group.as_deref(), Some("Root"));
        assert!(graph.resolve(&BTreeMap::new()).is_err());
    }

    #[test]
    fn rejects_cycles_missing_parents_duplicate_names_and_unknown_versions() {
        let mut graph = PortableGroupGraph {
            version: GROUP_GRAPH_VERSION,
            groups: vec![record(1, Some(2), "A"), record(2, Some(1), "B")],
        };
        assert!(graph.resolve(&BTreeMap::new()).is_err());
        graph.groups.pop();
        assert!(graph.resolve(&BTreeMap::new()).is_err());
        graph.groups.push(record(2, None, " A "));
        assert!(graph.resolve(&BTreeMap::new()).is_err());
        graph.groups[1].name = "B".into();
        graph.version += 1;
        assert!(graph.resolve(&BTreeMap::new()).is_err());
    }

    #[test]
    fn rejects_descendant_depth_overflow() {
        let links = (0..=MAX_GROUP_DEPTH)
            .map(|id| (id, id.checked_sub(1)))
            .collect();
        assert!(order_group_links(&links).is_err());
    }
}
