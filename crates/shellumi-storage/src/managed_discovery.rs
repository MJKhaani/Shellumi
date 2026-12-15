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
    /// Import a reviewed batch without altering existing profiles. Run credential and
    /// inventory writes in one transaction so failures cannot leave orphan identities.
    pub async fn import_jumpserver(
        &mut self,
        source: &str,
        group: &str,
        rows: &[shellumi_core::infrastructure::jumpserver::ImportHost],
        key: &shellumi_core::VaultKey,
    ) -> Result<usize, StorageError> {
        if rows.is_empty()
            || rows.len() > 10_000
            || source.is_empty()
            || source.len() > 512
            || !self.matches_identity_vault_key(key)
        {
            return Err(rejected(
                "Select hosts and unlock the owning encrypted personal vault.",
            ));
        }
        self.connection.execute("BEGIN IMMEDIATE", ()).await?;
        let result = self.write_jumpserver_import(source, group, rows, key).await;
        match result {
            Ok(count) if count > 0 => {
                if let Err(error) = self.connection.execute("COMMIT", ()).await {
                    if self.connection.execute("ROLLBACK", ()).await.is_err() {
                        tracing::error!("Could not roll back JumpServer import");
                    }
                    return Err(error.into());
                }
                tracing::info!(count, "Imported reviewed JumpServer profiles");
                Ok(count)
            }
            other => {
                self.connection.execute("ROLLBACK", ()).await?;
                other
            }
        }
    }

    async fn write_jumpserver_import(
        &mut self,
        source: &str,
        group: &str,
        rows: &[shellumi_core::infrastructure::jumpserver::ImportHost],
        key: &shellumi_core::VaultKey,
    ) -> Result<usize, StorageError> {
        use crate::{
            identity_password_migration::{install_active, Source},
            VaultHostPasswordEdit, VAULT_HOST_PASSWORD_MARKER, VAULT_IDENTITY_PASSWORD_MARKER,
        };
        use shellumi_core::{infrastructure::jumpserver::usable_address, SecretString};
        use std::collections::HashMap;

        if !self.supports_vault_host_passwords().await? {
            return Err(rejected(
                "JumpServer import requires an encrypted personal vault.",
            ));
        }
        let vault = self.vault_id().clone();
        let group = label(group)?;
        HostGroup::new(group, None, None, &[]).map_err(StorageError::InvalidGroup)?;
        let root = origin_id(&["jumpserver-group-v1", vault.as_str(), source, group]);
        let mut root_result = self.connection.query(
            "SELECT sync_id, parent_group, identity_id, windows_identity_id, auth_dependency_unresolved FROM groups WHERE vault_id=?1 AND name=?2",
            (vault.as_str(), group),
        ).await?;
        if let Some(existing) = root_result.next().await? {
            if existing.get::<Option<String>>(0)?.as_deref() != Some(&root)
                || existing.get::<Option<String>>(1)?.is_some()
                || existing.get::<Option<i64>>(2)?.is_some()
                || existing.get::<Option<i64>>(3)?.is_some()
                || existing.get::<i64>(4)? != 0
            {
                return Err(rejected(
                    "The group already exists with different settings. Choose a new group name.",
                ));
            }
        } else {
            self.connection
                .execute(
                    "INSERT INTO groups (name,tags,vault_id,sync_id) VALUES (?1,'',?2,?3)",
                    (group, vault.as_str(), root.as_str()),
                )
                .await?;
        }
        drop(root_result);
        let mut inputs = HashSet::new();
        let mut shared = HashMap::<&str, (&str, &SecretString)>::new();
        // Validate the whole plan, including reused template accounts, before writing anything.
        for row in rows {
            if !matches!(
                row.protocol,
                ConnectionProtocol::Ssh | ConnectionProtocol::Rdp
            ) || !usable_address(&row.address)
                || row.username.starts_with('-') && row.username != "-"
                || row.username == INHERITED_USERNAME
                || !inputs.insert((row.asset, row.protocol.as_str(), row.port))
            {
                return Err(rejected(
                    "Invalid or repeated JumpServer connection profile.",
                ));
            }
            if let Some(password) = &row.password {
                if row.username == "-"
                    || password.expose_secret().len() > 4096
                    || !shellumi_core::connection::is_askpass_secret_supported(
                        password.expose_secret(),
                    )
                {
                    return Err(rejected(
                        "Each saved password needs a supported nonempty username and password.",
                    ));
                }
            }
            if let Some(bucket) = row.shared_credential.as_deref() {
                let Some(password) = row.password.as_ref() else {
                    return Err(rejected(
                        "A group identity needs a password for every selected account.",
                    ));
                };
                let previous = shared
                    .entry(bucket)
                    .or_insert((row.username.as_str(), password));
                if *previous != (row.username.as_str(), password) {
                    return Err(rejected("Accounts selected for one identity have different passwords or usernames. Keep them host-specific instead."));
                }
            }
        }

        let mut count = 0;
        let mut groups = HashMap::<(&str, &str), String>::new();
        for row in rows {
            let name = label(&row.name)?;
            let protocol = row.protocol.as_str();
            let port = row.port.to_string();
            let asset = row.asset.to_string();
            let id = origin_id(&[
                "jumpserver-host-v1",
                vault.as_str(),
                source,
                &asset,
                protocol,
                &port,
            ]);
            let mut prior = self.connection.query(
                "SELECT 1 FROM hosts WHERE vault_id=?1 AND (sync_id=?2 OR (lower(hostname)=lower(?3) AND protocol=?4 AND port=?5)) LIMIT 1",
                (vault.as_str(), id.as_str(), row.address.as_str(), protocol, i64::from(row.port)),
            ).await?;
            if prior.next().await?.is_some() {
                continue;
            }
            drop(prior);
            let subgroup = if let Some(bucket) = row.shared_credential.as_deref() {
                let lookup = (bucket, protocol);
                if let Some(name) = groups.get(&lookup) {
                    name.clone()
                } else {
                    let subgroup_id =
                        origin_id(&["jumpserver-subgroup-v1", &root, bucket, protocol]);
                    let subgroup = fit_subgroup_name(
                        &format!("{group} / {}", row.username),
                        &format!(" · {protocol} {}", &subgroup_id[..8]),
                    );
                    let mut found = self.connection.query(
                        "SELECT name,parent_group,identity_id,windows_identity_id,auth_dependency_unresolved FROM groups WHERE vault_id=?1 AND sync_id=?2",
                        (vault.as_str(), subgroup_id.as_str()),
                    ).await?;
                    let subgroup = if let Some(existing) = found.next().await? {
                        let identity = if protocol == "ssh" {
                            existing.get::<Option<i64>>(2)?
                        } else {
                            existing.get::<Option<i64>>(3)?
                        };
                        if existing.get::<Option<String>>(1)?.as_deref() != Some(group)
                            || existing.get::<i64>(4)? != 0
                        {
                            return Err(rejected(
                                "The imported group changed. Choose a new group name.",
                            ));
                        }
                        let identity = identity
                            .ok_or_else(|| rejected("The imported group identity changed."))?;
                        let existing_name = existing.get::<String>(0)?;
                        drop(found);
                        let saved = self
                            .get_identity(identity)
                            .await?
                            .ok_or(StorageError::InvalidIdentityReference)?;
                        if saved.username != row.username
                            || saved.auth_method != AuthMethod::Password
                            || Some(
                                &self
                                    .resolve_active_identity_password(
                                        identity,
                                        &row.username,
                                        Some(key),
                                    )
                                    .await?,
                            ) != row.password.as_ref()
                        {
                            return Err(rejected("The imported group identity no longer matches. Keep the import host-specific or choose a new group."));
                        }
                        existing_name
                    } else {
                        drop(found);
                        let identity_name = fit_subgroup_name(
                            &format!("JumpServer · {}", row.username),
                            &format!(" · {protocol} {}", &subgroup_id[..8]),
                        );
                        let draft = shellumi_core::NewIdentity::new(
                            &identity_name,
                            &row.username,
                            AuthMethod::Password,
                        )
                        .map_err(StorageError::InvalidIdentity)?;
                        let identity = self.insert_identity(&draft).await?;
                        let sync_id = self
                            .connection
                            .query(
                                "SELECT sync_id FROM identities WHERE id=?1 AND vault_id=?2",
                                (identity, vault.as_str()),
                            )
                            .await?
                            .next()
                            .await?
                            .ok_or(StorageError::InvalidIdentityReference)?
                            .get::<String>(0)?;
                        install_active(
                            &self.connection,
                            &vault,
                            key,
                            identity,
                            &Source {
                                sync_id,
                                username: row.username.clone(),
                                reference: String::new(),
                            },
                            shared[bucket].1,
                        )
                        .await?;
                        self.connection.execute("UPDATE identities SET password_secret_ref=?1 WHERE id=?2 AND vault_id=?3",
                            (VAULT_IDENTITY_PASSWORD_MARKER, identity, vault.as_str())).await?;
                        let (ssh, desktop) = if protocol == "ssh" {
                            (Some(identity), None)
                        } else {
                            (None, Some(identity))
                        };
                        self.connection.execute(
                            "INSERT INTO groups (name,tags,parent_group,vault_id,sync_id,identity_id,windows_identity_id) VALUES (?1,'',?2,?3,?4,?5,?6)",
                            (subgroup.as_str(), group, vault.as_str(), subgroup_id.as_str(), ssh, desktop),
                        ).await?;
                        subgroup
                    };
                    groups.insert(lookup, subgroup.clone());
                    subgroup
                }
            } else {
                group.to_owned()
            };
            let inherited = row.shared_credential.is_some();
            let username = if inherited {
                INHERITED_USERNAME
            } else {
                row.username.as_str()
            };
            let destination = SshDestination::new(&row.address, username, row.port)
                .map_err(StorageError::InvalidDestination)?;
            let mut config = serde_json::Map::new();
            if let Some(icon) = row.icon.as_deref().and_then(icon_name) {
                config.insert(DISCOVERED_HOST_LOGO_KEY.into(), icon.into());
            }
            if inherited {
                config.insert("auth_mode".into(), "inherit_group".into());
            } else if row.password.is_some() {
                config.insert(VAULT_HOST_PASSWORD_MARKER.into(), true.into());
            } else {
                config.insert("auth_mode".into(), "ask".into());
            }
            let config = serde_json::Value::Object(config).to_string();
            self.connection.execute(
                "INSERT INTO hosts (name,hostname,username,port,group_name,tags,protocol,vault_id,sync_id,protocol_config) VALUES (?1,?2,?3,?4,?5,'',?6,?7,?8,?9)",
                (name,destination.host(),destination.username(),i64::from(row.port),subgroup.as_str(),protocol,vault.as_str(),id.as_str(),config.as_str()),
            ).await?;
            let host = self.connection.last_insert_rowid();
            if let Some(password) = row.password.as_ref().filter(|_| !inherited) {
                self.apply_vault_host_password_edit(
                    VaultHostPasswordEdit::Replace(key, password),
                    host,
                    &id,
                    &destination,
                    protocol,
                    Some(&config),
                )
                .await?;
            }
            count += 1;
        }
        Ok(count)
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
    async fn jumpserver_import_saves_group_and_direct_passwords_atomically_and_deduplicates() {
        use shellumi_core::{infrastructure::jumpserver::ImportHost, SecretString, VaultKey};
        let dir = tempfile::tempdir().unwrap();
        let key = VaultKey::generate().unwrap();
        let path = dir.path().join("jumpserver-test.db");
        let path = path.to_str().unwrap();
        let mut store = HostStore::open_with_key(path, Some(&key)).await.unwrap();
        let host = |id, name: &str, password: &str, shared: Option<&str>| ImportHost {
            asset: Uuid::from_u128(id),
            name: name.into(),
            address: format!("{name}.example"),
            protocol: ConnectionProtocol::Ssh,
            port: 2222,
            icon: None,
            username: "operator".into(),
            password: Some(SecretString::new(password.into())),
            shared_credential: shared.map(str::to_owned),
        };
        let mismatched = [
            host(1, "first", "test-password-one", Some("template")),
            host(2, "second", "different-test-password", Some("template")),
        ];
        assert!(store
            .import_jumpserver("test-instance", "Imported", &mismatched, &key)
            .await
            .is_err());
        assert!(store.list().await.unwrap().is_empty());
        assert!(store.get_group("Imported").await.unwrap().is_none());
        let rows = [
            host(1, "first", "test-password-one", Some("template")),
            host(2, "second", "test-password-one", Some("template")),
            host(3, "third", "test-password-three", None),
        ];
        assert_eq!(
            store
                .import_jumpserver("test-instance", "Imported", &rows, &key)
                .await
                .unwrap(),
            3
        );
        assert_eq!(
            store
                .import_jumpserver("test-instance", "Imported", &rows, &key)
                .await
                .unwrap(),
            0
        );
        drop(store);
        let store = HostStore::open_with_key(path, Some(&key)).await.unwrap();
        let hosts = store.list().await.unwrap();
        assert_eq!(hosts.len(), 3);
        for host in &hosts {
            assert_eq!(host.destination.port().get(), 2222);
            let group = store
                .effective_group(host.group_name.as_deref().unwrap())
                .await
                .unwrap()
                .unwrap();
            if host.name == "third" {
                assert!(group
                    .identity_for_protocol(ConnectionProtocol::Ssh)
                    .is_none());
                assert_eq!(
                    store
                        .resolve_vault_host_password(host, Some(&key))
                        .await
                        .unwrap(),
                    rows[2].password
                );
            } else {
                let id = group
                    .identity_for_protocol(ConnectionProtocol::Ssh)
                    .unwrap();
                let password = store
                    .resolve_active_identity_password(id, "operator", Some(&key))
                    .await
                    .unwrap();
                assert_eq!(Some(password), rows[0].password);
            }
        }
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
