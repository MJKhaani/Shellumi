//! Authenticated local inventory backup with portable group and identity links.
//! This is an explicitly versioned file, not a Google Drive or server snapshot.

use super::*;
use serde::{Deserialize, Serialize};
use shellumi_core::group_sync::PortableGroupGraph;
use std::collections::{BTreeMap, BTreeSet};

const FORMAT: &str = "shellumi-group-inventory";
const VERSION: u32 = 1;

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct GroupBackupFile {
    format: String,
    format_version: u32,
    vault_id: String,
    envelope: shellumi_core::EncryptedEnvelope,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Inventory {
    pub(crate) vault_id: String,
    pub(crate) graph: PortableGroupGraph,
    pub(crate) identities: Vec<SyncIdentityPayload>,
    pub(crate) hosts: Vec<BackupHost>,
    snippets: Vec<SyncSnippetPayload>,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct BackupHost {
    pub(crate) sync_id: String,
    name: String,
    hostname: String,
    username: String,
    port: u16,
    pub(crate) group_name: Option<String>,
    tags: Vec<String>,
    jump_host: Option<String>,
    startup_snippet: Option<String>,
    pub(crate) protocol: String,
    settings: Option<PortableProtocolSettings>,
    pub(crate) identity_sync_id: Option<String>,
}

fn invalid(message: &str) -> StorageError {
    tracing::warn!(reason = message, "Rejected local group inventory backup");
    StorageError::Serialization(message.into())
}

fn portable_id(value: Option<&str>) -> Result<&str, StorageError> {
    value
        .filter(|id| !id.is_empty() && !id.contains(":identity:") && !id.contains(":host:"))
        .ok_or_else(|| invalid("Missing or legacy device-local synchronization identifier."))
}

impl HostStore {
    async fn backup_scope_supported(&self) -> Result<(), StorageError> {
        if !self.list_tunnels().await?.is_empty()
            || !self.list_workspaces().await?.is_empty()
            || !self.list_shared_vaults().await?.is_empty()
            || !self.list_cloud_providers().await?.is_empty()
        {
            return Err(invalid(
                "Group inventory backup cannot yet preserve tunnels, workspaces, shared vaults or cloud providers. No partial backup was created.",
            ));
        }
        Ok(())
    }

    pub(crate) async fn backup_ids(
        &self,
        table: &str,
    ) -> Result<BTreeMap<i64, String>, StorageError> {
        let sql = match table {
            "hosts" => "SELECT id, sync_id FROM hosts WHERE vault_id = ?1",
            "identities" => "SELECT id, sync_id FROM identities WHERE vault_id = ?1",
            _ => return Err(invalid("Invalid backup identity table.")),
        };
        let mut rows = self
            .connection
            .query(sql, (self.vault_id().as_str(),))
            .await?;
        let mut ids = BTreeMap::new();
        while let Some(row) = rows.next().await? {
            let value: Option<String> = row.get(1)?;
            ids.insert(row.get(0)?, portable_id(value.as_deref())?.to_owned());
        }
        Ok(ids)
    }

    pub(crate) async fn build_inventory(
        &self,
        include_ssh_keys: bool,
    ) -> Result<Inventory, StorageError> {
        self.backup_scope_supported().await?;
        let graph = self.export_group_graph().await?;
        let identity_ids = self.backup_ids("identities").await?;
        let host_ids = self.backup_ids("hosts").await?;
        let mut identities = Vec::new();
        let mut identity_names = BTreeSet::new();
        for identity in self.list_identities().await? {
            if !include_ssh_keys && crate::portable_ssh_keys::is_portable_ssh_identity(&identity) {
                return Err(invalid(
                    "Use encrypted credential backup for vault SSH keys.",
                ));
            }
            if !identity_names.insert(identity.name.clone()) {
                return Err(invalid("Duplicate identity name."));
            }
            identities.push(SyncIdentityPayload {
                sync_id: Some(
                    identity_ids
                        .get(&identity.id)
                        .ok_or_else(|| invalid("Identity changed during backup."))?
                        .clone(),
                ),
                name: identity.name,
                username: identity.username,
                auth_method: identity.auth_method,
                password_secret_ref: None,
                key_path: None,
                passphrase_secret_ref: None,
                certificate_path: None,
                tags: identity.tags,
                comment: identity.comment,
            });
        }
        let mut snippets = Vec::new();
        let mut snippet_names = BTreeSet::new();
        let mut snippet_ids = BTreeMap::new();
        for snippet in self.list_snippets().await? {
            if !snippet_names.insert(snippet.name.clone()) {
                return Err(invalid("Duplicate snippet name."));
            }
            snippet_ids.insert(snippet.id, snippet.name.clone());
            snippets.push(SyncSnippetPayload {
                name: snippet.name,
                command: snippet.command,
                description: snippet.description,
                tags: snippet.tags,
            });
        }
        let mut hosts = Vec::new();
        for host in self.list().await? {
            if host.auth_dependency_unresolved {
                return Err(invalid("Host has an unresolved credential dependency."));
            }
            let protocol = shellumi_core::ConnectionProtocol::parse(&host.protocol)
                .ok_or_else(|| invalid("Unknown host protocol."))?;
            let mut settings =
                PortableProtocolSettings::from_local_json(host.protocol_config.as_deref());
            if settings.is_none()
                && host
                    .protocol_config
                    .as_deref()
                    .is_some_and(|s| !s.trim().is_empty())
            {
                return Err(invalid("Invalid host protocol settings."));
            }
            if let Some(settings) = &mut settings {
                settings.ssh_binary = None;
            }
            let identity_sync_id = host
                .identity_id
                .map(|id| {
                    identity_ids
                        .get(&id)
                        .cloned()
                        .ok_or(StorageError::InvalidIdentityReference)
                })
                .transpose()?;
            let startup_snippet = host
                .startup_snippet_id
                .map(|id| {
                    snippet_ids
                        .get(&id)
                        .cloned()
                        .ok_or_else(|| invalid("Missing startup snippet."))
                })
                .transpose()?;
            hosts.push(BackupHost {
                sync_id: host_ids
                    .get(&host.id)
                    .ok_or_else(|| invalid("Host changed during backup."))?
                    .clone(),
                name: host.name,
                hostname: host.destination.host().to_owned(),
                username: host.destination.username().to_owned(),
                port: host.destination.port().get(),
                group_name: host.group_name,
                tags: host.tags,
                jump_host: host.jump_host,
                startup_snippet,
                protocol: protocol.as_str().into(),
                settings,
                identity_sync_id,
            });
        }
        Ok(Inventory {
            vault_id: self.vault_id().as_str().into(),
            graph,
            identities,
            hosts,
            snippets,
        })
    }

    pub(crate) async fn export_group_backup(
        &self,
        passphrase: &str,
    ) -> Result<GroupBackupFile, StorageError> {
        if passphrase.chars().count() < 12 {
            return Err(invalid(
                "Backup passphrase must contain at least 12 characters.",
            ));
        }
        self.connection.execute("BEGIN", ()).await?;
        let result = async {
            self.ensure_vault_host_password_export_allowed().await?;
            self.build_inventory(false).await
        }
        .await;
        let inventory = match result {
            Ok(inventory) => {
                self.connection.execute("COMMIT", ()).await?;
                inventory
            }
            Err(error) => {
                let _ = self.connection.execute("ROLLBACK", ()).await;
                return Err(error);
            }
        };
        let envelope =
            shellumi_core::encrypt_entity(passphrase, FORMAT, &inventory.vault_id, &inventory)?;
        tracing::info!("Created authenticated local group inventory backup");
        Ok(GroupBackupFile {
            format: FORMAT.into(),
            format_version: VERSION,
            vault_id: inventory.vault_id,
            envelope,
        })
    }

    pub(crate) async fn restore_group_backup(
        &mut self,
        passphrase: &str,
        backup: &GroupBackupFile,
    ) -> Result<(), StorageError> {
        if backup.format != FORMAT
            || backup.format_version != VERSION
            || backup.vault_id != self.vault_id().as_str()
            || backup.envelope.associated_data != format!("{FORMAT}:{}", backup.vault_id)
            || backup.envelope.format_version != 1
            || backup.envelope.suite != "argon2id_aes256gcm_legacy"
            || backup.envelope.salt.is_empty()
            || backup.envelope.kdf_iterations != shellumi_core::DEFAULT_KDF_ITERATIONS
        {
            return Err(invalid(
                "Unsupported or wrong-vault group inventory backup.",
            ));
        }
        let inventory: Inventory = shellumi_core::decrypt_entity(passphrase, &backup.envelope)?;
        if inventory.vault_id != backup.vault_id {
            return Err(invalid("Backup vault binding mismatch."));
        }

        self.connection.execute("BEGIN IMMEDIATE", ()).await?;
        let result = self.restore_inventory(inventory, false).await;
        match result {
            Ok(()) => {
                self.connection.execute("COMMIT", ()).await?;
                tracing::info!("Restored authenticated local group inventory backup");
                Ok(())
            }
            Err(error) => {
                let _ = self.connection.execute("ROLLBACK", ()).await;
                Err(error)
            }
        }
    }

    pub(crate) async fn restore_inventory(
        &mut self,
        inventory: Inventory,
        include_ssh_keys: bool,
    ) -> Result<(), StorageError> {
        self.backup_scope_supported().await?;
        // Never replace an unrelated existing inventory or a cloud revision.
        let empty = shellumi_core::SyncVault::new(self.vault_id().as_str(), 0);
        self.validate_drive_import(&empty, "").await?;
        if !self.list().await?.is_empty()
            || !self.list_groups().await?.is_empty()
            || !self.list_identities().await?.is_empty()
            || !self.list_snippets().await?.is_empty()
        {
            return Err(invalid(
                "Restore group inventory into an empty matching local vault.",
            ));
        }
        let vault = self.vault_id().as_str().to_owned();
        let mut ids = BTreeMap::new();
        let mut names = BTreeSet::new();
        for identity in inventory.identities {
            if !include_ssh_keys
                && crate::portable_ssh_keys::is_portable_ssh_method(&identity.auth_method)
            {
                return Err(invalid(
                    "Portable SSH keys require an encrypted credential backup.",
                ));
            }
            let sync_id = portable_id(identity.sync_id.as_deref())?;
            if ids.contains_key(sync_id) || !names.insert(identity.name.trim().to_owned()) {
                return Err(invalid("Duplicate portable identity."));
            }
            if identity.password_secret_ref.is_some()
                || identity.passphrase_secret_ref.is_some()
                || identity.key_path.is_some()
                || identity.certificate_path.is_some()
            {
                return Err(invalid(
                    "Portable inventory contains device-local credentials.",
                ));
            }
            let mut new_identity = shellumi_core::NewIdentity::new(
                &identity.name,
                &identity.username,
                identity.auth_method,
            )?;
            new_identity.tags = identity.tags;
            new_identity.comment = identity.comment;
            let id = if crate::portable_ssh_keys::is_portable_ssh_method(&new_identity.auth_method)
            {
                // Credential restore runs this and authenticated key installation in one transaction.
                self.insert_identity(&new_identity).await?
            } else {
                self.create_identity(&new_identity).await?
            };
            self.connection
                .execute(
                    "UPDATE identities SET sync_id = ?1 WHERE id = ?2 AND vault_id = ?3",
                    (sync_id, id, vault.as_str()),
                )
                .await?;
            ids.insert(sync_id.to_owned(), id);
        }
        self.merge_group_graph_in_transaction(&inventory.graph)
            .await?;
        let mut snippets = BTreeMap::new();
        for item in inventory.snippets {
            let snippet = Snippet::new(&item.name, &item.command, item.description, &item.tags)?;
            if snippets.contains_key(&snippet.name) {
                return Err(invalid("Duplicate portable snippet."));
            }
            let id = self.add_snippet(&snippet).await?;
            snippets.insert(snippet.name, id);
        }
        let mut host_ids = BTreeSet::new();
        for host in inventory.hosts {
            let sync_id = portable_id(Some(&host.sync_id))?;
            if !host_ids.insert(sync_id.to_owned()) {
                return Err(invalid("Duplicate portable host."));
            }
            let protocol = shellumi_core::ConnectionProtocol::parse(&host.protocol)
                .ok_or_else(|| invalid("Unknown host protocol."))?;
            let identity_id = host
                .identity_sync_id
                .as_deref()
                .map(|id| {
                    ids.get(id)
                        .copied()
                        .ok_or(StorageError::InvalidIdentityReference)
                })
                .transpose()?;
            if let Some(id) = identity_id {
                let identity = self
                    .get_identity(id)
                    .await?
                    .ok_or(StorageError::InvalidIdentityReference)?;
                if !shellumi_core::ProtocolCapabilities::for_protocol(protocol)
                    .is_auth_method_compatible(&identity.auth_method)
                {
                    return Err(StorageError::InvalidIdentityReference);
                }
            }
            let snippet_id = host
                .startup_snippet
                .as_deref()
                .map(|name| {
                    snippets
                        .get(name)
                        .copied()
                        .ok_or_else(|| invalid("Missing startup snippet."))
                })
                .transpose()?;
            let destination = SshDestination::new(&host.hostname, &host.username, host.port)
                .map_err(StorageError::InvalidDestination)?;
            let mut portable = host.settings;
            if let Some(settings) = &mut portable {
                settings.ssh_binary = None;
            }
            let settings = portable
                .as_ref()
                .and_then(PortableProtocolSettings::to_sanitized_json);
            let id = self
                .add_full(
                    &host.name,
                    &destination,
                    host.group_name.as_deref(),
                    &host.tags,
                    host.jump_host.as_deref(),
                    snippet_id,
                    protocol.as_str(),
                    settings.as_deref(),
                    identity_id,
                )
                .await?;
            self.connection
                .execute(
                    "UPDATE hosts SET sync_id = ?1 WHERE id = ?2 AND vault_id = ?3",
                    (sync_id, id, vault.as_str()),
                )
                .await?;
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn authenticated_inventory_round_trip_preserves_links_and_rejects_wrong_password() {
        let mut source = HostStore::open(":memory:").await.unwrap();
        let mut target = HostStore::open(":memory:").await.unwrap();
        let identity = shellumi_core::NewIdentity::new(
            "Login",
            "operator",
            shellumi_core::AuthMethod::Password,
        )
        .unwrap();
        let dummy = source.create_identity(&identity).await.unwrap();
        source.delete_identity(dummy).await.unwrap();
        let login = source.create_identity(&identity).await.unwrap();
        let root = HostGroup::new("Root", None, None, &[])
            .unwrap()
            .with_identity_id(Some(login))
            .with_windows_identity_id(Some(login));
        source.add_group(&root).await.unwrap();
        let child = HostGroup::new("Child", None, None, &[])
            .unwrap()
            .with_parent_group(Some("Root".into()));
        source.add_group(&child).await.unwrap();
        let snippet = Snippet::new("Startup", "echo ready", None, &[]).unwrap();
        let snippet_id = source.add_snippet(&snippet).await.unwrap();
        source
            .add_full(
                "Server",
                &SshDestination::new("example.org", "operator", 3389).unwrap(),
                Some("Child"),
                &[],
                None,
                Some(snippet_id),
                "rdp",
                None,
                Some(login),
            )
            .await
            .unwrap();
        let backup = source
            .export_group_backup("strong-backup-password")
            .await
            .unwrap();
        let json = serde_json::to_string(&backup).unwrap();
        assert!(!json.contains("example.org"));
        assert!(target
            .restore_group_backup("incorrect-password", &backup)
            .await
            .is_err());
        assert!(target.list_groups().await.unwrap().is_empty());
        target
            .restore_group_backup("strong-backup-password", &backup)
            .await
            .unwrap();
        let host = target.list().await.unwrap().pop().unwrap();
        let effective = target.effective_group("Child").await.unwrap().unwrap();
        assert_eq!(host.identity_id, effective.windows_identity_id);
        assert_eq!(effective.identity_id, effective.windows_identity_id);
        assert_eq!(host.group_name.as_deref(), Some("Child"));
        assert_eq!(
            host.startup_snippet_id,
            Some(target.list_snippets().await.unwrap()[0].id)
        );
        assert_eq!(
            source.export_group_graph().await.unwrap(),
            target.export_group_graph().await.unwrap()
        );
        assert!(target
            .restore_group_backup("strong-backup-password", &backup)
            .await
            .is_err());
    }
}
