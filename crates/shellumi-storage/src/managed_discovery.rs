//! Atomic, additive import of reviewed discovery rows. This never performs discovery or connects.

use std::{collections::HashSet, net::IpAddr};

use ring::digest::{digest, SHA256};
use shellumi_core::{
    group::INHERITED_USERNAME,
    host_logo::{icon_name, DISCOVERED_HOST_LOGO_KEY},
    infrastructure::managed_discovery::ImportRow,
    AuthMethod, ConnectionProtocol, HostGroup, ProtocolCapabilities, SshDestination,
};
use turso::transaction::TransactionBehavior;
use uuid::Uuid;

use crate::{validated_name, HostStore, StorageError};

const MAX_ROWS: usize = 1024;
const MAX_GROUP_BYTES: usize = 255;

fn rejected(message: &str) -> StorageError {
    StorageError::Serialization(message.into())
}

fn origin_id(parts: &[&str]) -> String {
    // All parts are length-delimited; stable identities contain no raw provider data.
    let mut key = Vec::new();
    for component in parts {
        key.extend_from_slice(&(component.len() as u64).to_be_bytes());
        key.extend_from_slice(component.as_bytes());
    }
    let hash = digest(&SHA256, &key);
    let mut bytes = [0; 16];
    bytes.copy_from_slice(&hash.as_ref()[..16]);
    bytes[6] = (bytes[6] & 0x0f) | 0x80; // UUIDv8 (application-defined)
    bytes[8] = (bytes[8] & 0x3f) | 0x80;
    Uuid::from_bytes(bytes).to_string()
}

fn label(name: &str) -> Result<&str, StorageError> {
    let name = validated_name(name)?;
    if name.len() > MAX_GROUP_BYTES {
        return Err(rejected(
            "A discovery name is too long. Use a shorter name.",
        ));
    }
    Ok(name)
}

fn fit_subgroup_name(name: &str, suffix: &str) -> String {
    let mut end = name.len().min(MAX_GROUP_BYTES - suffix.len());
    while !name.is_char_boundary(end) {
        end -= 1;
    }
    format!("{}{suffix}", name[..end].trim_end())
}

fn source_key(value: &str) -> Result<&str, StorageError> {
    if value.is_empty() || value.len() > 2048 || value.chars().any(char::is_control) {
        return Err(rejected(
            "A discovery record has an invalid source identifier.",
        ));
    }
    Ok(value)
}

fn usable(ip: IpAddr) -> bool {
    match ip.to_canonical() {
        IpAddr::V4(v) => {
            v.octets()[0] != 0 && v.octets()[0] < 224 && !v.is_loopback() && !v.is_link_local()
        }
        IpAddr::V6(v) => {
            !v.is_unspecified()
                && !v.is_loopback()
                && !v.is_multicast()
                && !v.is_unicast_link_local()
        }
    }
}

impl HostStore {
    /// Add reviewed SSH/RDP profiles without remapping existing groups, identities or hosts.
    /// Returned count includes only newly committed hosts; exact repeats insert nothing.
    pub async fn import_managed_discovery(
        &mut self,
        group_name: &str,
        ssh_identity: Option<i64>,
        rdp_identity: Option<i64>,
        rows: &[ImportRow],
    ) -> Result<usize, StorageError> {
        if rows.len() > MAX_ROWS || !rows.iter().any(|row| row.ssh || row.rdp) {
            return Err(rejected(
                "Select one or more discovered hosts within the import limit.",
            ));
        }
        let group = label(group_name)?;
        HostGroup::new(group, None, None, &[]).map_err(StorageError::InvalidGroup)?;
        let use_ssh = rows.iter().any(|row| row.ssh);
        let use_rdp = rows.iter().any(|row| row.rdp);
        if (use_ssh && ssh_identity.is_none()) || (use_rdp && rdp_identity.is_none()) {
            return Err(rejected(
                "Choose an identity for each connection type being imported.",
            ));
        }
        let ssh_identity = ssh_identity.filter(|_| use_ssh);
        let rdp_identity = rdp_identity.filter(|_| use_rdp);
        let vault = self.host_vault_id.as_str();
        super::server_sync::owner_key_setup::require_legacy_inventory_writable(self).await?;
        let tx = self
            .connection
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .await?;

        let mut contexts = tx
            .query(
                "SELECT server_connection_id, sync_enabled FROM vault_contexts WHERE id = ?1",
                (vault,),
            )
            .await?;
        if let Some(context) = contexts.next().await? {
            let server: Option<String> = context.get(0)?;
            let sync: i64 = context.get(1)?;
            if server.is_some() || sync != 0 {
                return Err(rejected("Discovery import into a synced vault is not supported yet. Choose a local vault."));
            }
        }
        drop(contexts);

        // Validate the identities within the write transaction and never read secrets here.
        for (id, protocol) in [
            (ssh_identity, ConnectionProtocol::Ssh),
            (rdp_identity, ConnectionProtocol::Rdp),
        ] {
            let Some(id) = id else { continue };
            let mut query = tx
                .query(
                    "SELECT auth_method FROM identities WHERE id = ?1 AND vault_id = ?2",
                    (id, vault),
                )
                .await?;
            let row = query
                .next()
                .await?
                .ok_or(StorageError::InvalidIdentityReference)?;
            let method: String = row.get(0)?;
            let method = serde_json::from_str::<AuthMethod>(&method)
                .or_else(|_| AuthMethod::parse(&method, None))
                .map_err(|_| StorageError::InvalidIdentityReference)?;
            if !ProtocolCapabilities::for_protocol(protocol).is_auth_method_compatible(&method) {
                return Err(StorageError::InvalidIdentityReference);
            }
        }

        let root_key = origin_id(&["managed-discovery-group-v1", vault, group]);
        let mut existing = tx.query(
            "SELECT sync_id, parent_group, identity_id, windows_identity_id, auth_dependency_unresolved
             FROM groups WHERE vault_id = ?1 AND name = ?2",
            (vault, group),
        ).await?;
        let root_exists = if let Some(row) = existing.next().await? {
            let id: Option<String> = row.get(0)?;
            let parent: Option<String> = row.get(1)?;
            let ssh: Option<i64> = row.get(2)?;
            let rdp: Option<i64> = row.get(3)?;
            let unresolved: i64 = row.get(4)?;
            if id.as_deref() != Some(&root_key)
                || parent.is_some()
                || (ssh_identity.is_some() && ssh != ssh_identity)
                || (rdp_identity.is_some() && rdp != rdp_identity)
                || unresolved != 0
            {
                return Err(rejected("The target group already exists with different settings. Choose a new group name; existing groups will not be changed."));
            }
            true
        } else {
            false
        };
        drop(existing);
        if !root_exists {
            tx.execute(
                "INSERT INTO groups (name, tags, identity_id, windows_identity_id, vault_id, sync_id)
                 VALUES (?1, '', ?2, ?3, ?4, ?5)",
                (group, ssh_identity, rdp_identity, vault, root_key.as_str()),
            ).await?;
        }

        let mut endpoints = HashSet::new();
        let mut inventory = tx.query(
            "SELECT hostname, protocol, port FROM hosts WHERE vault_id = ?1 AND protocol IN ('ssh', 'rdp')",
            (vault,),
        ).await?;
        while let Some(row) = inventory.next().await? {
            let hostname: String = row.get(0)?;
            let protocol: String = row.get(1)?;
            let port: i64 = row.get(2)?;
            if let Ok(ip) = hostname.parse::<IpAddr>() {
                endpoints.insert((ip.to_canonical(), protocol, port));
            }
        }
        drop(inventory);

        let mut imported = 0;
        let mut seen = HashSet::new();
        for row in rows.iter().filter(|row| row.ssh || row.rdp) {
            let source = source_key(&row.stable_id)?;
            if !seen.insert(source) {
                return Err(rejected(
                    "The selection contains a repeated discovery record.",
                ));
            }
            let name = label(&row.name)?;
            let ip = row.address.to_canonical();
            if !usable(ip) {
                return Err(rejected("An imported host has an unusable address."));
            }
            let ip = ip.to_string();
            let subgroup = if let Some((parent, parent_label)) = &row.host {
                let key = origin_id(&[
                    "managed-discovery-subgroup-v1",
                    &root_key,
                    source_key(parent)?,
                ]);
                let name = format!("{group} / {}", label(parent_label)?);
                let name = fit_subgroup_name(&name, "");
                HostGroup::new(&name, None, None, &[]).map_err(StorageError::InvalidGroup)?;
                let mut existing = tx.query(
                    "SELECT name, parent_group, identity_id, windows_identity_id, auth_dependency_unresolved
                     FROM groups WHERE vault_id = ?1 AND sync_id = ?2",
                    (vault, key.as_str()),
                ).await?;
                let subgroup =
                    if let Some(saved) = existing.next().await? {
                        let saved_name: String = saved.get(0)?;
                        let saved_parent: Option<String> = saved.get(1)?;
                        let ssh: Option<i64> = saved.get(2)?;
                        let rdp: Option<i64> = saved.get(3)?;
                        let unresolved: i64 = saved.get(4)?;
                        if saved_parent.as_deref() != Some(group)
                            || ssh.is_some()
                            || rdp.is_some()
                            || unresolved != 0
                        {
                            return Err(rejected(
                            "An existing discovery subgroup has changed. No hosts were imported.",
                        ));
                        }
                        saved_name
                    } else {
                        drop(existing);
                        let mut candidate = name.clone();
                        let mut count = 0;
                        for attempt in 0..2 {
                            count = tx.execute(
                            "INSERT INTO groups (name, tags, parent_group, vault_id, sync_id)
                             VALUES (?1, '', ?2, ?3, ?4) ON CONFLICT(name, vault_id) DO NOTHING",
                            (candidate.as_str(), group, vault, key.as_str()),
                        ).await?;
                            if count == 1 {
                                break;
                            }
                            if attempt == 0 {
                                candidate = fit_subgroup_name(&name, &format!(" · {}", &key[..8]));
                            }
                        }
                        if count != 1 {
                            return Err(rejected(
                                "An ESXi subgroup name is already in use. No hosts were imported.",
                            ));
                        }
                        candidate
                    };
                subgroup
            } else {
                group.to_owned()
            };

            let protocol_config =
                row.os_icon.as_deref().and_then(icon_name).map(|icon| {
                    serde_json::json!({ (DISCOVERED_HOST_LOGO_KEY): icon }).to_string()
                });
            for (enabled, protocol, port) in [
                (row.ssh, ConnectionProtocol::Ssh, 22),
                (row.rdp, ConnectionProtocol::Rdp, 3389),
            ] {
                if !enabled {
                    continue;
                }
                let destination = SshDestination::new(&ip, INHERITED_USERNAME, port)
                    .map_err(StorageError::InvalidDestination)?;
                let id = origin_id(&[
                    "managed-discovery-host-v1",
                    vault,
                    source,
                    protocol.as_str(),
                ]);
                let mut prior = tx.query(
                    "SELECT hostname, port, group_name, protocol, username, identity_id, auth_dependency_unresolved
                     FROM hosts WHERE vault_id = ?1 AND sync_id = ?2",
                    (vault, id.as_str()),
                ).await?;
                if let Some(previous) = prior.next().await? {
                    let address: String = previous.get(0)?;
                    let port: i64 = previous.get(1)?;
                    let existing_group: Option<String> = previous.get(2)?;
                    let existing_protocol: String = previous.get(3)?;
                    let username: String = previous.get(4)?;
                    let identity: Option<i64> = previous.get(5)?;
                    let unresolved: i64 = previous.get(6)?;
                    if address != destination.host()
                        || port != i64::from(destination.port().get())
                        || existing_group.as_deref() != Some(subgroup.as_str())
                        || existing_protocol != protocol.as_str()
                        || username != INHERITED_USERNAME
                        || identity.is_some()
                        || unresolved != 0
                    {
                        return Err(rejected("A previously discovered host has a different address, group, or connection profile. Update it manually; no hosts were imported."));
                    }
                    continue;
                }
                drop(prior);
                if !endpoints.insert((
                    row.address.to_canonical(),
                    protocol.as_str().to_owned(),
                    i64::from(destination.port().get()),
                )) {
                    continue;
                }
                tx.execute(
                    "INSERT INTO hosts (name, hostname, username, port, group_name, tags, protocol, vault_id, sync_id, protocol_config)
                     VALUES (?1, ?2, ?3, ?4, ?5, '', ?6, ?7, ?8, ?9)",
                    (
                        name, destination.host(), destination.username(), i64::from(destination.port().get()),
                        subgroup.as_str(), protocol.as_str(), vault, id.as_str(), protocol_config.as_deref(),
                    ),
                ).await?;
                imported += 1;
            }
        }
        if imported == 0 {
            tx.rollback().await?;
        } else {
            tx.commit().await?;
        }
        Ok(imported)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use shellumi_core::NewIdentity;

    fn row(id: &str, address: &str) -> ImportRow {
        ImportRow {
            stable_id: id.into(),
            name: format!("VM {id}"),
            host: Some(("host-1".into(), "ESXi 1".into())),
            address: address.parse().unwrap(),
            os_icon: Some("os_windows_server".into()),
            ssh: true,
            rdp: true,
        }
    }

    async fn identity(store: &mut HostStore, name: &str) -> i64 {
        store
            .create_identity(&NewIdentity::new(name, "operator", AuthMethod::Password).unwrap())
            .await
            .unwrap()
    }

    #[tokio::test]
    async fn imported_discovered_cisco_ssh_defaults_to_separate_monitoring() {
        let mut store = HostStore::open(":memory:").await.unwrap();
        let identity = identity(&mut store, "Switch login").await;
        let mut switch = row("cdp/seed/switch1", "192.0.2.15");
        switch.host = None;
        switch.os_icon = Some("os_cisco_ios".into());
        switch.rdp = false;
        assert_eq!(
            store
                .import_managed_discovery("Switches", Some(identity), None, &[switch])
                .await
                .unwrap(),
            1
        );
        let hosts = store.list().await.unwrap();
        assert!(shellumi_core::host_logo::separate_ssh_monitor(
            hosts[0].protocol_config.as_deref(),
            None,
        ));
    }

    #[tokio::test]
    async fn discovery_import_is_idempotent_and_refuses_silent_vm_moves() {
        let mut store = HostStore::open(":memory:").await.unwrap();
        let ssh_identity = identity(&mut store, "SSH").await;
        let rdp_identity = identity(&mut store, "Windows").await;
        let original = row("provider/source/machine", "192.0.2.10");
        let mut rediscovered = original.clone();
        rediscovered.os_icon = Some("os_ubuntu".into());
        for (proposal, count) in [(&original, 2), (&rediscovered, 0)] {
            assert_eq!(
                store
                    .import_managed_discovery(
                        "Discovered",
                        Some(ssh_identity),
                        Some(rdp_identity),
                        std::slice::from_ref(proposal),
                    )
                    .await
                    .unwrap(),
                count
            );
        }
        let hosts = store.list().await.unwrap();
        assert_eq!(hosts.len(), 2);
        for host in &hosts {
            assert_eq!(host.group_name.as_deref(), Some("Discovered / ESXi 1"));
            assert!(host.identity_id.is_none());
            let cfg: serde_json::Value =
                serde_json::from_str(host.protocol_config.as_deref().unwrap()).unwrap();
            assert_eq!(cfg[DISCOVERED_HOST_LOGO_KEY], "os_windows_server");
            assert!(cfg.get("host_logo").is_none());
            let group = store
                .effective_group(host.group_name.as_deref().unwrap())
                .await
                .unwrap()
                .unwrap();
            assert_eq!(
                group.identity_for_protocol(host.protocol()),
                Some(if host.protocol() == ConnectionProtocol::Ssh {
                    ssh_identity
                } else {
                    rdp_identity
                })
            );
        }
        let mut moved = original;
        moved.address = "192.0.2.11".parse().unwrap();
        moved.host = Some(("host-2".into(), "ESXi 2".into()));
        assert!(store
            .import_managed_discovery(
                "Discovered",
                Some(ssh_identity),
                Some(rdp_identity),
                &[moved],
            )
            .await
            .is_err());
        assert_eq!(store.list().await.unwrap().len(), 2);
        assert!(store
            .get_group("Discovered / ESXi 2")
            .await
            .unwrap()
            .is_none());
    }

    #[tokio::test]
    async fn discovery_import_distinguishes_compute_hosts_with_equal_names() {
        let mut store = HostStore::open(":memory:").await.unwrap();
        let shared = identity(&mut store, "Shared").await;
        let first = row("provider/source/first", "192.0.2.3");
        let mut second = row("provider/source/second", "192.0.2.4");
        second.os_icon = Some("../../unsafe".into());
        second.host = Some(("host-2".into(), "ESXi 1".into()));
        let mut rows = vec![first, second];
        assert_eq!(
            store
                .import_managed_discovery("New", Some(shared), Some(shared), &rows)
                .await
                .unwrap(),
            4
        );
        rows.reverse();
        assert_eq!(
            store
                .import_managed_discovery("New", Some(shared), Some(shared), &rows)
                .await
                .unwrap(),
            0
        );
        assert!(store
            .list()
            .await
            .unwrap()
            .iter()
            .filter(|host| host.destination.host() == "192.0.2.4")
            .all(|host| host.protocol_config.is_none()));
        let groups = store.list_groups().await.unwrap();
        assert_eq!(groups.len(), 3);
        assert_eq!(
            groups
                .iter()
                .filter(|group| group.parent_group.as_deref() == Some("New"))
                .count(),
            2
        );
    }

    #[tokio::test]
    async fn discovery_import_groups_a_300_vm_vcenter_batch_by_esxi_host() {
        let mut store = HostStore::open(":memory:").await.unwrap();
        let ssh = identity(&mut store, "VCenter SSH").await;
        let rdp = identity(&mut store, "VCenter RDP").await;
        let rows: Vec<_> = (0..300)
            .map(|index| {
                let target = if index < 149 {
                    "ESXi A"
                } else if index < 299 {
                    "ESXi B"
                } else {
                    "Unassigned"
                };
                let network = if index < 250 {
                    "198.51.100"
                } else {
                    "203.0.113"
                };
                let mut vm = row(
                    &format!("vcenter/test/vm-{index}"),
                    &format!("{network}.{}", 1 + index % 250),
                );
                vm.host = Some((format!("vcenter/test/{target}"), target.into()));
                vm.ssh = index % 2 == 0;
                vm.rdp = !vm.ssh;
                vm
            })
            .collect();
        assert_eq!(
            store
                .import_managed_discovery("VMware", Some(ssh), Some(rdp), &rows)
                .await
                .unwrap(),
            300,
        );
        let master = store.get_group("VMware").await.unwrap().unwrap();
        assert!(master.parent_group.is_none());
        let hosts = store.list().await.unwrap();
        for (name, count) in [("ESXi A", 149), ("ESXi B", 150), ("Unassigned", 1)] {
            let name = format!("VMware / {name}");
            let group = store.get_group(&name).await.unwrap().unwrap();
            assert_eq!(group.parent_group.as_deref(), Some("VMware"));
            let members: Vec<_> = hosts
                .iter()
                .filter(|host| host.group_name.as_deref() == Some(name.as_str()))
                .collect();
            assert_eq!(members.len(), count);
            let effective = store.effective_group(&name).await.unwrap().unwrap();
            for host in members {
                assert!(host.identity_id.is_none());
                assert_eq!(
                    effective.identity_for_protocol(host.protocol()),
                    Some(if host.protocol() == ConnectionProtocol::Ssh {
                        ssh
                    } else {
                        rdp
                    }),
                );
            }
        }
    }

    #[tokio::test]
    async fn discovery_import_rolls_back_after_invalid_selection_and_preserves_manual_hosts() {
        let mut store = HostStore::open(":memory:").await.unwrap();
        let shared = identity(&mut store, "Shared").await;
        let rows = [row("new", "192.0.2.3"), row("invalid", "127.0.0.1")];
        assert!(store
            .import_managed_discovery("New", Some(shared), Some(shared), &rows)
            .await
            .is_err());
        assert!(store.list().await.unwrap().is_empty());
        assert!(store.list_groups().await.unwrap().is_empty());

        let existing = SshDestination::new("192.0.2.3", "admin", 22).unwrap();
        store
            .add("Manual", &existing, None, &[], None, None)
            .await
            .unwrap();
        assert_eq!(
            store
                .import_managed_discovery("New", Some(shared), Some(shared), &rows[..1])
                .await
                .unwrap(),
            1
        );
        let all = store.list().await.unwrap();
        assert_eq!(all.len(), 2);
        assert!(all
            .iter()
            .any(|entry| entry.name == "Manual" && entry.group_name.is_none()));
    }
}
