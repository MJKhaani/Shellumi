//! Snippets actions.
use super::*;

impl Shellumi {
    fn can_remove_legacy_snippets(&self) -> bool {
        self.unlock_vault_modal.is_none()
            && matches!(self.hosts, HostState::Loaded(_))
            && !self.is_active_vault_remote()
            && self.active_vault_keys.contains_key(&self.active_vault_id)
    }

    pub(crate) fn legacy_snippet_ids(&self) -> Vec<i64> {
        if !self.can_remove_legacy_snippets() {
            return Vec::new();
        }
        let packages: std::collections::HashSet<_> = self
            .snippet_package_specs
            .iter()
            .map(|package| package.name.as_str())
            .collect();
        self.snippets
            .iter()
            .filter(|snippet| {
                !shellumi_core::snippet::snippet_package_name(&snippet.tags)
                    .is_some_and(|name| packages.contains(name.as_str()))
            })
            .map(|snippet| snippet.id)
            .collect()
    }

    pub(crate) fn remove_legacy_snippets(
        &mut self,
        vault_id: &str,
        generation: u64,
        reviewed: Vec<i64>,
        cx: &mut Context<Self>,
    ) {
        if self.active_vault_id != vault_id
            || self.vault_load_generation != generation
            || !self.can_remove_legacy_snippets()
        {
            tracing::debug!("Ignored legacy snippet cleanup after vault context change");
            return;
        }
        let Some(path) = self.active_vault_db_path() else {
            return;
        };
        let Ok(vault) = shellumi_core::VaultId::new(vault_id) else {
            return;
        };
        let Some(key) = self.active_vault_keys.get(vault_id).cloned() else {
            return;
        };
        let vault_id = vault_id.to_owned();
        let task = cx.background_executor().spawn(async move {
            let runtime = tokio::runtime::Builder::new_current_thread()
                .build()
                .map_err(|error| error.to_string())?;
            runtime.block_on(async {
                let mut store = HostStore::open_existing_with_key(&path, Some(&key))
                    .await
                    .map_err(|error| error.to_string())?;
                store.set_vault_id(vault);
                store
                    .delete_legacy_snippets(&reviewed)
                    .await
                    .map_err(|error| error.to_string())
            })
        });
        cx.spawn(async move |app, cx| {
            let result = task.await;
            let _ = app.update(cx, |app, cx| {
                if app.active_vault_id != vault_id
                    || app.vault_load_generation != generation
                    || app.unlock_vault_modal.is_some()
                {
                    return;
                }
                match result {
                    Ok(removed) => {
                        let removed: std::collections::HashSet<_> = removed.into_iter().collect();
                        app.snippets.retain(|snippet| !removed.contains(&snippet.id));
                        if app.desktop.selected_snippet.is_some_and(|id| removed.contains(&id)) {
                            app.desktop.selected_snippet = None;
                        }
                        if app.inspector_coordinator.active().is_some_and(|inspector| {
                            matches!(inspector.target, crate::ui::inspector::InspectorTarget::Snippet(Some(id)) if removed.contains(&id))
                        }) {
                            app.inspector_close(cx);
                        }
                        if app.snippet_modal.as_ref().is_some_and(|modal| removed.contains(&modal.snippet_id)) {
                            app.snippet_modal = None;
                        }
                        if !removed.is_empty() {
                            app.desktop.snippet_package = None;
                            app.load_hosts(cx);
                        }
                        app.desktop.message = Some(format!("Removed {} legacy snippets.", removed.len()));
                    }
                    Err(_) => {
                        tracing::warn!("Legacy snippet cleanup failed; transaction was not applied");
                        app.desktop.message = Some("Could not remove legacy snippets. No snippets were removed.".into());
                    }
                }
                cx.notify();
            });
        }).detach();
    }

    pub(crate) fn can_import_starter_snippets(&self) -> bool {
        self.snippets.is_empty()
            && self.unlock_vault_modal.is_none()
            && matches!(self.hosts, HostState::Loaded(_))
            && !self.is_active_vault_remote()
    }

    pub(crate) fn import_starter_snippets(&mut self, cx: &mut Context<Self>) {
        let generation = self.vault_load_generation;
        if !self.can_import_starter_snippets()
            || self.desktop.starter_snippets_import_generation == Some(generation)
        {
            return;
        }
        let Some(path) = self.active_vault_db_path() else {
            return;
        };
        let Ok(vault) = shellumi_core::VaultId::new(&self.active_vault_id) else {
            return;
        };
        let vault_id = self.active_vault_id.clone();
        let key = self.active_vault_key();
        self.desktop.starter_snippets_import_generation = Some(generation);
        cx.notify();
        let import = cx.background_executor().spawn(async move {
            let runtime = tokio::runtime::Builder::new_current_thread()
                .build()
                .map_err(|error| error.to_string())?;
            runtime.block_on(async move {
                let mut store = HostStore::open_existing_with_key(&path, key.as_ref())
                    .await
                    .map_err(|error| error.to_string())?;
                store.set_vault_id(vault);
                let count = store
                    .import_starter_snippets()
                    .await
                    .map_err(|error| error.to_string())?;
                Ok::<_, String>((
                    count,
                    async {
                        Ok::<_, shellumi_storage::StorageError>((
                            store.list_snippets().await?,
                            store.list_snippet_packages().await?,
                        ))
                    }
                    .await,
                ))
            })
        });
        cx.spawn(async move |app, cx| {
            let result = import.await;
            let _ = app.update(cx, |app, cx| {
                if app.active_vault_id != vault_id || app.vault_load_generation != generation {
                    tracing::debug!("Ignoring starter snippet result after vault change");
                    return;
                }
                app.desktop.starter_snippets_import_generation = None;
                match result {
                    Ok((count, Ok((snippets, packages)))) => {
                        app.snippets = snippets;
                        app.snippet_package_specs = packages;
                        app.desktop.message = Some(if count == 0 {
                            "Starter snippets weren’t imported because this vault already has snippets.".into()
                        } else {
                            app.desktop.snippet_package = None;
                            if app.page == Some("Snippets") {
                                app.desktop.search.update(cx, |input, cx| input.set_value("", cx));
                            }
                            format!("Imported {count} starter snippets.")
                        });
                    }
                    Ok((count, Err(_))) => {
                        tracing::warn!(count, "Could not reload snippets after checking starter import");
                        app.desktop.message = Some(if count == 0 {
                            "This vault already has snippets. Reopen the vault to refresh the list.".into()
                        } else {
                            format!("Imported {count} starter snippets. Reopen the vault to refresh the list.")
                        });
                    }
                    Err(error) => {
                        tracing::warn!("Could not import starter snippets");
                        app.desktop.message = Some(format!("Could not import starter snippets: {error}"));
                    }
                }
                cx.notify();
            });
        }).detach();
    }

    pub(crate) fn insert_snippet(
        &mut self,
        snippet_id: i64,
        execute: bool,
        cx: &mut Context<Self>,
    ) {
        let Some(snippet) = self.snippets.iter().find(|s| s.id == snippet_id).cloned() else {
            return;
        };

        if execute || !snippet.variables.is_empty() {
            self.open_snippet_modal(&snippet, execute, cx);
            return;
        }

        let Some(active_idx) = self.active_tab_idx else {
            return;
        };
        let Some(tab) = self.tabs.get_mut(active_idx) else {
            return;
        };
        let active_pane_idx = tab.active_pane_idx.min(tab.panes.len().saturating_sub(1));
        let Some(pane) = tab.panes.get_mut(active_pane_idx) else {
            return;
        };
        if pane.vault_id != self.active_vault_id || self.unlock_vault_modal.is_some() {
            return;
        }
        if pane.protects_interactive_input() {
            pane.message = Some("Snippets are disabled for this protected terminal.".into());
            cx.notify();
            return;
        }
        let Some(session) = &pane.session else {
            return;
        };

        let params = std::collections::HashMap::new();
        if let Ok(cmd) = shellumi_core::render_command(&snippet.command, &params) {
            let Ok(bytes) = snippet_paste_bytes(&cmd) else {
                pane.message = Some("Paste only accepts a single line without control characters. Use the preview to run scripts.".into());
                cx.notify();
                return;
            };
            match session.input(bytes) {
                Ok(()) => {}
                Err(crate::session::SessionInputError::Closed) => {
                    pane.message = Some("Session closed.".to_string());
                    pane.session = None;
                    cx.notify();
                }
                Err(error) => {
                    pane.message = Some(error.to_string());
                    cx.notify();
                }
            }
        }
    }

    pub(crate) fn open_snippet_modal(
        &mut self,
        snippet: &SavedSnippet,
        execute: bool,
        cx: &mut Context<Self>,
    ) {
        let variables = snippet
            .variables
            .iter()
            .map(|v| {
                let default_val = v.default_value.clone();
                let initial_val = default_val.clone().unwrap_or_default();
                let input = if v.is_secret {
                    let placeholder = if default_val.is_some() {
                        "Default configured (enter to override)"
                    } else {
                        "Secret value required"
                    };
                    cx.new(|cx| TextInput::new(cx, &initial_val, placeholder).masked())
                } else {
                    let placeholder = default_val.as_deref().unwrap_or("Value required");
                    cx.new(|cx| TextInput::new(cx, &initial_val, placeholder))
                };
                SnippetModalVariable {
                    name: v.name.clone(),
                    is_secret: v.is_secret,
                    default_value: default_val,
                    input,
                }
            })
            .collect();

        self.load_snippet_target_preferences(snippet.id, cx);
        let (target_pane_id, target_session_generation) =
            self.default_snippet_pane(snippet.id).unzip();

        self.snippet_modal = Some(SnippetModalState {
            snippet_id: snippet.id,
            snippet_name: snippet.name.clone(),
            command_template: snippet.command.clone(),
            execute,
            variables,
            error: None,
            target_pane_id,
            target_session_generation: target_session_generation.unwrap_or_default(),
            target_vault_generation: self.vault_load_generation,
            target_vault_id: self.active_vault_id.clone(),
        });
        cx.notify();
    }

    pub(crate) fn dismiss_snippet_modal(&mut self, cx: &mut Context<Self>) {
        self.snippet_modal = None;
        cx.notify();
    }

    pub(crate) fn apply_snippet_modal(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        let Some(modal) = &self.snippet_modal else {
            return;
        };

        let mut params = std::collections::HashMap::new();
        for var in &modal.variables {
            let raw = var.input.read(cx).value();
            let val = if var.is_secret {
                raw.to_string()
            } else {
                raw.trim().to_string()
            };
            if !val.is_empty() {
                params.insert(var.name.clone(), val);
            }
        }

        match shellumi_core::render_command(&modal.command_template, &params) {
            Ok(cmd) => {
                let execute = modal.execute;
                let Some(target_pane_id) = modal.target_pane_id else {
                    if let Some(m) = &mut self.snippet_modal {
                        m.error =
                            Some("No target terminal pane captured for this snippet.".to_string());
                    }
                    cx.notify();
                    return;
                };
                let target_gen = modal.target_session_generation;
                let target_vault = modal.target_vault_id.clone();
                if self.active_vault_id != target_vault
                    || self.vault_load_generation != modal.target_vault_generation
                    || self.unlock_vault_modal.is_some()
                {
                    if let Some(m) = &mut self.snippet_modal {
                        m.error =
                            Some("Active vault changed; snippet execution aborted.".to_string());
                    }
                    cx.notify();
                    return;
                }
                let Some((tab_idx, pane_idx)) =
                    self.tabs.iter().enumerate().find_map(|(idx, tab)| {
                        tab.panes
                            .iter()
                            .position(|pane| {
                                pane.id == target_pane_id
                                    && pane.session_generation == target_gen
                                    && pane.vault_id == target_vault
                            })
                            .map(|pane| (idx, pane))
                    })
                else {
                    if let Some(m) = &mut self.snippet_modal {
                        m.error = Some("Target terminal session is no longer active; snippet execution aborted.".to_string());
                    }
                    cx.notify();
                    return;
                };
                let pane = &mut self.tabs[tab_idx].panes[pane_idx];
                if pane.protects_interactive_input() {
                    if let Some(modal) = &mut self.snippet_modal {
                        modal.error =
                            Some("Snippets are disabled for this protected terminal.".into());
                    }
                    cx.notify();
                    return;
                }
                let Some(session) = &pane.session else {
                    if let Some(m) = &mut self.snippet_modal {
                        m.error = Some("Target terminal session is closed.".to_string());
                    }
                    cx.notify();
                    return;
                };

                let bytes = if execute {
                    format!("{cmd}\r").into_bytes()
                } else {
                    match snippet_paste_bytes(&cmd) {
                        Ok(bytes) => bytes,
                        Err(error) => {
                            if let Some(m) = &mut self.snippet_modal {
                                m.error = Some(error.into());
                            }
                            cx.notify();
                            return;
                        }
                    }
                };
                let delivered = match session.input(bytes) {
                    Ok(()) => true,
                    Err(crate::session::SessionInputError::Closed) => {
                        pane.message = Some("Session closed.".to_string());
                        pane.session = None;
                        false
                    }
                    Err(error) => {
                        pane.message = Some(error.to_string());
                        false
                    }
                };
                if delivered {
                    self.snippet_modal = None;
                    if execute {
                        self.tabs[tab_idx].active_pane_idx = pane_idx;
                        self.select_tab(Some(tab_idx), window, cx);
                    }
                } else if let Some(modal) = &mut self.snippet_modal {
                    modal.error =
                        Some("Could not deliver the snippet to the selected terminal.".into());
                }
                cx.notify();
            }
            Err(err) => {
                if let Some(m) = &mut self.snippet_modal {
                    m.error = Some(err.to_string());
                    cx.notify();
                }
            }
        }
    }
}

fn snippet_paste_bytes(command: &str) -> Result<Vec<u8>, &'static str> {
    if command.chars().any(char::is_control) {
        return Err("Paste only accepts a single line without control characters. Use the preview to run scripts.");
    }
    Ok(command.as_bytes().to_vec())
}

#[cfg(test)]
mod snippet_paste_tests {
    use super::snippet_paste_bytes;

    #[test]
    fn paste_only_never_sends_line_endings_or_terminal_controls() {
        assert_eq!(
            snippet_paste_bytes("echo سلام").unwrap(),
            "echo سلام".as_bytes()
        );
        for command in ["echo a\necho b", "echo a\r", "echo a\t", "echo a\x1b[201~"] {
            assert!(snippet_paste_bytes(command).is_err());
        }
    }
}
