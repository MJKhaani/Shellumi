//! Authenticated, stable-ID Drive group inventory reader.
//!
//! This is groundwork for a future v3 cutover. Live Drive publishing, restore,
//! consent and SQL application deliberately still reject v3 until a verified
//! migration and atomic handling of winning tombstones are available.
use super::{decrypt_entity, revisions::protocol_error, SyncEntityType, SyncError, SyncVault};
use crate::{
    group_sync::{PortableGroup, PortableGroupGraph, GROUP_GRAPH_VERSION},
    AuthMethod, ConnectionProtocol, HostGroup, ProtocolCapabilities, VaultId, VaultKey,
};
use base64::{engine::general_purpose::STANDARD, Engine};
use serde::Deserialize;
use std::collections::{BTreeMap, BTreeSet};
use uuid::Uuid;

/// Authenticated portable snapshot schema for UUID-keyed inventory.
pub const SNAPSHOT_SCHEMA: u32 = 3;
/// Outer wrapper version; deployed readers reject this before publishing.
pub const STATE_FORMAT: u32 = 2;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DriveGroupInventory {
    graph: PortableGroupGraph,
    host_groups: BTreeMap<Uuid, Option<Uuid>>,
    tombstoned_groups: BTreeSet<Uuid>,
    tombstoned_hosts: BTreeSet<Uuid>,
    tombstoned_identities: BTreeSet<Uuid>,
}

#[derive(Deserialize)]
struct IdentityLink {
    sync_id: Uuid,
    auth_method: AuthMethod,
}

#[derive(Deserialize)]
struct HostLink {
    sync_id: Uuid,
    protocol: String,
    group_sync_id: Option<Uuid>,
    identity_sync_id: Option<Uuid>,
}

fn canonical_id(id: &str) -> Result<Uuid, SyncError> {
    Uuid::parse_str(id)
        .ok()
        .filter(|value| !value.is_nil() && id == value.to_string())
        .ok_or_else(|| protocol_error("Portable group inventory requires canonical UUIDs"))
}

fn require_role(
    reference: Option<Uuid>,
    protocol: ConnectionProtocol,
    identities: &BTreeMap<Uuid, AuthMethod>,
) -> Result<(), SyncError> {
    if let Some(reference) = reference {
        let method = identities
            .get(&reference)
            .ok_or_else(|| protocol_error("Portable inventory has a missing identity link"))?;
        if !ProtocolCapabilities::for_protocol(protocol).is_auth_method_compatible(method) {
            return Err(protocol_error(
                "Portable inventory identity has the wrong protocol role",
            ));
        }
    }
    Ok(())
}

impl DriveGroupInventory {
    /// Open a strictly authenticated v3 publication for this vault. Record
    /// ciphertext must be scoped to its exact entity type and stable object ID.
    /// Only the group/host/identity link projection is read here; other record
    /// types still require their own SQL/apply validation before live sync.
    pub fn open(
        vault: &SyncVault,
        expected_vault: &VaultId,
        key: &VaultKey,
    ) -> Result<Self, SyncError> {
        if vault.vault_id != expected_vault.as_str() || vault.schema_version != SNAPSHOT_SCHEMA {
            return Err(protocol_error("Not a v3 group publication for this vault"));
        }
        vault.validate_cloud_revision_at_format(key, true, STATE_FORMAT)?;

        let mut seen = BTreeSet::new();
        let mut groups = Vec::new();
        let mut hosts = BTreeMap::new();
        let mut identities = BTreeMap::new();
        let mut tombstoned_groups = BTreeSet::new();
        let mut tombstoned_hosts = BTreeSet::new();
        let mut tombstoned_identities = BTreeSet::new();
        let pass = STANDARD.encode(key.expose_bytes());

        for record in &vault.records {
            let tombstones = match record.entity_type {
                SyncEntityType::Group => &mut tombstoned_groups,
                SyncEntityType::Host => &mut tombstoned_hosts,
                SyncEntityType::Identity => &mut tombstoned_identities,
                _ => continue,
            };
            let id = canonical_id(&record.object_id)?;
            if record.version == 0 || !seen.insert((record.entity_type.to_string(), id)) {
                return Err(protocol_error(
                    "Duplicate or unversioned portable inventory record",
                ));
            }
            if record.deleted {
                if record.envelope.is_some() {
                    return Err(protocol_error(
                        "Portable deletion must not carry a live payload",
                    ));
                }
                tombstones.insert(id);
                continue;
            }
            let envelope = record.envelope.as_ref().ok_or_else(|| {
                protocol_error("Live portable inventory record has no ciphertext")
            })?;
            let expected_aad = format!(
                "shellumi:drive-record:v1:{}:{}:{}",
                vault.vault_id, record.entity_type, record.object_id
            );
            if envelope.associated_data != expected_aad
                || !envelope.salt.is_empty()
                || envelope.kdf_iterations != 0
                || envelope.format_version != 1
                || envelope.suite != "aes256gcm_dek_v1"
            {
                return Err(protocol_error(
                    "Portable inventory record has invalid cryptographic binding",
                ));
            }

            match record.entity_type {
                SyncEntityType::Group => {
                    let group = decrypt_entity::<PortableGroup>(&pass, envelope)?;
                    if group.id != id {
                        return Err(protocol_error(
                            "Portable group payload ID does not match its record",
                        ));
                    }
                    groups.push(group);
                }
                SyncEntityType::Host => {
                    let raw = decrypt_entity::<serde_json::Value>(&pass, envelope)?;
                    if raw.get("group_sync_id").is_none()
                        || ["group_name", "identity_name", "identity_id"]
                            .iter()
                            .any(|key| raw.get(*key).is_some_and(|value| !value.is_null()))
                    {
                        return Err(protocol_error(
                            "Portable hosts require stable membership and identity links",
                        ));
                    }
                    let host: HostLink = serde_json::from_value(raw)
                        .map_err(|_| protocol_error("Malformed portable host linkage"))?;
                    if host.sync_id != id {
                        return Err(protocol_error(
                            "Portable host payload ID does not match its record",
                        ));
                    }
                    hosts.insert(id, host);
                }
                SyncEntityType::Identity => {
                    let identity = decrypt_entity::<IdentityLink>(&pass, envelope)
                        .map_err(|_| protocol_error("Malformed portable identity linkage"))?;
                    if identity.sync_id != id {
                        return Err(protocol_error(
                            "Portable identity payload ID does not match its record",
                        ));
                    }
                    identities.insert(id, identity.auth_method);
                }
                _ => unreachable!("filtered inventory record types"),
            }
        }

        let group_ids = groups.iter().map(|group| group.id).collect::<BTreeSet<_>>();
        for group in &groups {
            for (reference, protocol) in [
                (
                    group.ssh_identity_sync_id.as_deref(),
                    ConnectionProtocol::Ssh,
                ),
                (
                    group.windows_identity_sync_id.as_deref(),
                    ConnectionProtocol::Rdp,
                ),
            ] {
                require_role(
                    reference.map(canonical_id).transpose()?,
                    protocol,
                    &identities,
                )?;
            }
        }
        let mut host_groups = BTreeMap::new();
        for (id, host) in hosts {
            if host
                .group_sync_id
                .is_some_and(|group| !group_ids.contains(&group))
            {
                return Err(protocol_error(
                    "Portable host references a missing or deleted group",
                ));
            }
            let protocol = ConnectionProtocol::parse(&host.protocol)
                .ok_or_else(|| protocol_error("Portable host uses an unrecognized protocol"))?;
            require_role(host.identity_sync_id, protocol, &identities)?;
            host_groups.insert(id, host.group_sync_id);
        }
        let graph = PortableGroupGraph {
            version: GROUP_GRAPH_VERSION,
            groups,
        };
        // Verify graph topology, names and role dependencies before a consumer
        // can obtain the inventory. These temporary values never leave memory;
        // only the receiving vault maps stable IDs to real database row IDs.
        let topology_only = identities.keys().map(|id| (id.to_string(), 1)).collect();
        graph
            .resolve(&topology_only)
            .map_err(|_| protocol_error("Portable group graph has invalid or unresolved links"))?;
        Ok(Self {
            graph,
            host_groups,
            tombstoned_groups,
            tombstoned_hosts,
            tombstoned_identities,
        })
    }

    pub fn graph(&self) -> &PortableGroupGraph {
        &self.graph
    }
    pub fn host_groups(&self) -> &BTreeMap<Uuid, Option<Uuid>> {
        &self.host_groups
    }
    pub fn tombstoned_groups(&self) -> &BTreeSet<Uuid> {
        &self.tombstoned_groups
    }
    pub fn tombstoned_hosts(&self) -> &BTreeSet<Uuid> {
        &self.tombstoned_hosts
    }
    pub fn tombstoned_identities(&self) -> &BTreeSet<Uuid> {
        &self.tombstoned_identities
    }

    /// Resolve group identity links to distinct local IDs on the receiving device.
    pub fn resolve_groups(
        &self,
        identities: &BTreeMap<String, i64>,
    ) -> Result<Vec<HostGroup>, SyncError> {
        let mut unique_local_ids = BTreeSet::new();
        let references = self
            .graph
            .groups
            .iter()
            .flat_map(|group| {
                [
                    group.ssh_identity_sync_id.as_ref(),
                    group.windows_identity_sync_id.as_ref(),
                ]
                .into_iter()
                .flatten()
            })
            .collect::<BTreeSet<_>>();
        for reference in references {
            let Some(id) = identities.get(reference).filter(|id| **id > 0) else {
                return Err(protocol_error(
                    "Receiving vault is missing a verified group identity",
                ));
            };
            if !unique_local_ids.insert(id) {
                return Err(protocol_error(
                    "Distinct portable identities share a receiving database row",
                ));
            }
        }
        self.graph
            .resolve(identities)
            .map_err(|_| protocol_error("Receiving vault is missing a verified group identity"))
    }
}

#[cfg(test)]
mod tests;
