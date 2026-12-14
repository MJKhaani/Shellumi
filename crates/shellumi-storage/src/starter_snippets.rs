//! Small, offline collection of single-line, read-only terminal commands.
use crate::{HostStore, StorageError};
use shellumi_core::snippet::{
    assign_snippet_package, SnippetCompatibility, SnippetPlatform, SnippetShell,
};
use shellumi_core::Snippet;
use turso::transaction::{Transaction, TransactionBehavior};

const STARTER_COLLECTION: &[(&str, &str, &str, &str)] = &[
    (
        "Bash",
        "Current directory",
        "pwd",
        "Print the current working directory.",
    ),
    (
        "Bash",
        "Filesystem space",
        "df -h",
        "Show used and available space on mounted filesystems.",
    ),
    (
        "Bash",
        "List files",
        "ls -lah",
        "List files, including hidden entries, with readable sizes.",
    ),
    (
        "Zsh",
        "Current directory",
        "pwd",
        "Print the current working directory.",
    ),
    (
        "Zsh",
        "Filesystem space",
        "df -h",
        "Show used and available space on mounted filesystems.",
    ),
    (
        "Zsh",
        "List files",
        "ls -lah",
        "List files, including hidden entries, with readable sizes.",
    ),
    (
        "PowerShell",
        "Current directory",
        "Get-Location",
        "Print the current working directory.",
    ),
    (
        "PowerShell",
        "Filesystem drives",
        "Get-PSDrive -PSProvider FileSystem",
        "Show filesystem drives and their available space where supported.",
    ),
    (
        "PowerShell",
        "List files",
        "Get-ChildItem -Force",
        "List files, including hidden entries.",
    ),
    (
        "CMD",
        "Current directory",
        "cd",
        "Print the current working directory.",
    ),
    (
        "CMD",
        "List files",
        "dir /a",
        "List all entries in the current directory.",
    ),
    (
        "CMD",
        "Windows version",
        "ver",
        "Print the Windows version.",
    ),
];

const STARTER_PACKAGES: &[(&str, SnippetCompatibility)] = &[
    (
        "Bash starter",
        SnippetCompatibility {
            platform: SnippetPlatform::Any,
            shell: SnippetShell::Bash,
        },
    ),
    (
        "Zsh starter",
        SnippetCompatibility {
            platform: SnippetPlatform::Any,
            shell: SnippetShell::Zsh,
        },
    ),
    (
        "PowerShell starter",
        SnippetCompatibility {
            platform: SnippetPlatform::Any,
            shell: SnippetShell::PowerShell,
        },
    ),
    (
        "CMD starter",
        SnippetCompatibility {
            platform: SnippetPlatform::Windows,
            shell: SnippetShell::Cmd,
        },
    ),
];

fn starters() -> Result<Vec<Snippet>, StorageError> {
    STARTER_COLLECTION
        .iter()
        .map(|(shell, name, command, description)| {
            let mut snippet = Snippet::new(
                format!("{shell}: {name}"),
                *command,
                Some((*description).into()),
                &["Starter".into(), (*shell).into()],
            )
            .map_err(StorageError::InvalidSnippet)?;
            assign_snippet_package(&mut snippet.tags, Some(&format!("{shell} starter")))
                .map_err(StorageError::InvalidSnippet)?;
            Ok(snippet)
        })
        .collect()
}

impl HostStore {
    /// Seed only a truly empty, writable vault. The empty check and all inserts
    /// share the writer lock; simultaneous imports or edits cannot merge data
    /// into somebody else's nonempty library.
    pub async fn import_starter_snippets(&self) -> Result<usize, StorageError> {
        let starters = starters()?;
        let tx =
            Transaction::new_unchecked(&self.connection, TransactionBehavior::Immediate).await?;
        let outcome = async {
            crate::server_sync::owner_key_setup::require_legacy_inventory_writable(self).await?;
            let vault = self.vault_id().as_str();
            if tx
                .query(
                    "SELECT 1 FROM snippets WHERE vault_id = ?1 LIMIT 1",
                    (vault,),
                )
                .await?
                .next()
                .await?
                .is_some()
            {
                return Ok(0);
            }
            for (name, compatibility) in STARTER_PACKAGES {
                let mut rows = tx.query(
                    "SELECT compatibility FROM snippet_packages WHERE vault_id = ?1 AND name = ?2",
                    (vault, *name),
                ).await?;
                let compatibility = serde_json::to_string(compatibility).map_err(|_| {
                    StorageError::Serialization("Could not encode starter package compatibility.".into())
                })?;
                if let Some(row) = rows.next().await? {
                    if row.get::<String>(0)? != compatibility {
                        tracing::debug!("Starter package name conflicts with an existing package");
                        return Err(StorageError::Serialization(
                            "A starter package name is already used by a package with different compatibility.".into(),
                        ));
                    }
                }
                drop(rows);
                tx.execute(
                    "INSERT INTO snippet_packages (vault_id, name, compatibility) VALUES (?1, ?2, ?3)
                     ON CONFLICT(vault_id, name) DO NOTHING",
                    (vault, *name, compatibility.as_str()),
                ).await?;
            }
            for snippet in &starters {
                tx.execute(
                    "INSERT INTO snippets (name, command, description, tags, variables, vault_id)
                     VALUES (?1, ?2, ?3, ?4, '[]', ?5)",
                    (
                        snippet.name.as_str(),
                        snippet.command.as_str(),
                        snippet.description.as_deref(),
                        snippet.tags.join(","),
                        vault,
                    ),
                )
                .await?;
            }
            Ok(starters.len())
        }
        .await;
        match outcome {
            Ok(count) => {
                tx.commit().await?;
                tracing::debug!(count, "Finished starter snippet import");
                Ok(count)
            }
            Err(error) => {
                tx.rollback().await?;
                tracing::warn!("Starter snippet import did not commit");
                Err(error)
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use shellumi_core::snippet::snippet_package_name;
    use std::collections::HashSet;

    #[test]
    fn starter_pack_is_small_and_uses_single_line_commands_without_parameters() {
        let snippets = starters().unwrap();
        assert_eq!(snippets.len(), 12);
        let mut names = HashSet::new();
        for snippet in &snippets {
            assert!(names.insert(&snippet.name));
            assert!(snippet.variables.is_empty());
            assert!(!snippet
                .command
                .contains(['\n', '\r', ';', '|', '&', '>', '<']));
            assert_eq!(snippet.tags[0], "Starter");
            assert_eq!(
                snippet_package_name(&snippet.tags),
                Some(format!("{} starter", snippet.tags[1]))
            );
        }
        for shell in ["PowerShell", "CMD", "Bash", "Zsh"] {
            assert_eq!(
                snippets.iter().filter(|row| row.tags[1] == shell).count(),
                3
            );
        }
    }

    #[tokio::test]
    async fn starter_import_stays_in_active_vault_and_never_changes_existing_snippets() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("vault.db");
        let path = path.to_str().unwrap();
        let key = shellumi_core::VaultKey::generate().unwrap();
        let mut store = HostStore::open_with_key(path, Some(&key)).await.unwrap();
        let custom = Snippet::new("Existing", "pwd", None, &[]).unwrap();
        store.add_snippet(&custom).await.unwrap();
        assert_eq!(store.import_starter_snippets().await.unwrap(), 0);
        let scope = shellumi_core::VaultId::new("secondary").unwrap();
        store.set_vault_id(scope.clone());
        assert_eq!(store.import_starter_snippets().await.unwrap(), 12);
        drop(store);
        let mut store = HostStore::open_existing_with_key(path, Some(&key))
            .await
            .unwrap();
        store.set_vault_id(scope);
        assert_eq!(store.import_starter_snippets().await.unwrap(), 0);
        assert_eq!(store.list_snippets().await.unwrap().len(), 12);
        assert_eq!(store.list_snippet_packages().await.unwrap().len(), 4);
        store.set_vault_id(shellumi_core::VaultId::new(crate::LEGACY_LOCAL_VAULT_ID).unwrap());
        assert!(store.list_snippet_packages().await.unwrap().is_empty());
        let original = store.list_snippets().await.unwrap();
        assert_eq!(original.len(), 1);
        assert_eq!(original[0].name, custom.name);
    }
}
