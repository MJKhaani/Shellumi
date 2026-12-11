//! Groups actions.
use super::*;

impl Shellumi {
    pub(crate) fn allows_local_group_links(&self) -> bool {
        self.extended_group_sync_limitation().is_none()
    }

    pub(crate) fn extended_group_sync_limitation(&self) -> Option<&'static str> {
        group_sync_limitation(
            self.is_active_vault_remote(),
            self.drive_consent
                .as_ref()
                .is_some_and(|(id, enabled)| id == &self.active_vault_id && *enabled),
        )
    }

    pub(crate) fn open_group_inspector(&mut self, group_name: &str, cx: &mut Context<Self>) {
        self.open_group_inspector_with_parent(group_name, None, cx);
    }

    pub(crate) fn open_group_inspector_with_parent(
        &mut self,
        group_name: &str,
        preferred_parent: Option<&str>,
        cx: &mut Context<Self>,
    ) {
        let existing = self.desktop.groups.iter().find(|g| g.name == group_name);
        let default_user = existing
            .and_then(|g| g.default_username.clone())
            .unwrap_or_default();
        let default_port = existing
            .and_then(|g| g.default_port)
            .map(|p| p.get().to_string())
            .unwrap_or_default();
        let identity_id = existing.and_then(|g| g.identity_id);
        let windows_identity_id = existing.and_then(|g| g.windows_identity_id);
        let parent_name = existing
            .and_then(|g| g.parent_group.clone())
            .or_else(|| {
                if group_name.is_empty() {
                    preferred_parent
                        .map(str::to_owned)
                        .or_else(|| self.selected_group.clone())
                } else {
                    None
                }
            })
            .unwrap_or_default();

        let name = cx.new(|cx| TextInput::new(cx, group_name, "Group name"));
        let parent_group = cx.new(|cx| TextInput::new(cx, &parent_name, "Parent Group"));
        let default_username = cx.new(|cx| TextInput::new(cx, &default_user, "Default username"));
        let default_port = cx.new(|cx| TextInput::new(cx, &default_port, "22"));

        self.observe_inspector_inputs([&name, &parent_group, &default_username, &default_port], cx);

        self.group_inspector = Some(GroupInspectorState {
            original_name: group_name.to_string(),
            name,
            parent_group,
            default_username,
            default_port,
            identity_id,
            windows_identity_id,
            group_picker: None,
            advanced_defaults_open: false,
            inline_identity: None,
            inline_base_dirty: false,
            cloud_sync: true,
            error: None,
        });
        cx.notify();
    }

    pub(crate) fn save_group_inspector(&mut self, cx: &mut Context<Self>) {
        if self
            .group_inspector
            .as_ref()
            .is_none_or(|ins| ins.inline_identity.is_some())
        {
            return;
        }
        let Some(gen) = self.inspector_coordinator.start_save() else {
            return;
        };
        let Some(inspector) = &self.group_inspector else {
            return;
        };
        let new_name = inspector.name.read(cx).value().trim().to_string();
        let active_vid = self.active_vault_id.clone();
        if new_name.is_empty() {
            if let Some(ins) = &mut self.group_inspector {
                ins.error = Some("Group name cannot be empty".into());
                self.inspector_coordinator.fail_save(
                    &active_vid,
                    gen,
                    "Group name cannot be empty".into(),
                );
                cx.notify();
            }
            return;
        }
        let orig_name = inspector.original_name.clone();
        let default_user = inspector
            .default_username
            .read(cx)
            .value()
            .trim()
            .to_string();
        let default_port_str = inspector.default_port.read(cx).value().trim().to_string();
        let default_port = match parse_group_default_port(&default_port_str) {
            Ok(port) => port,
            Err(error) => {
                self.inspector_coordinator
                    .fail_save(&active_vid, gen, error.to_string());
                if let Some(ins) = &mut self.group_inspector {
                    ins.error = Some(error.to_string());
                }
                cx.notify();
                return;
            }
        };
        let identity_id = inspector.identity_id;
        let windows_identity_id = inspector.windows_identity_id;
        let parent_group = inspector.parent_group.read(cx).value().trim().to_string();
        let parent_group = (!parent_group.is_empty()).then_some(parent_group);
        if let Some(error) = self
            .extended_group_sync_limitation()
            .filter(|_| parent_group.is_some() || windows_identity_id.is_some())
        {
            tracing::debug!("Blocked unsupported extended group settings in a synchronized vault");
            self.inspector_coordinator
                .fail_save(&active_vid, gen, error.to_owned());
            if let Some(ins) = &mut self.group_inspector {
                ins.error = Some(error.to_owned());
            }
            cx.notify();
            return;
        }

        let Some(db_path) = self.active_vault_db_path() else {
            let error = "Vault storage is unavailable.".to_string();
            self.inspector_coordinator
                .fail_save(&active_vid, gen, error.clone());
            if let Some(ins) = &mut self.group_inspector {
                ins.error = Some(error);
            }
            cx.notify();
            return;
        };
        let vault_key = self.active_vault_key();

        let group_res = shellumi_core::HostGroup::new(
            &new_name,
            if default_user.is_empty() {
                None
            } else {
                Some(&default_user)
            },
            default_port,
            &[],
        );

        let group = match group_res {
            Ok(g) => g
                .with_identity_id(identity_id)
                .with_windows_identity_id(windows_identity_id)
                .with_parent_group(parent_group),
            Err(e) => {
                if let Some(ins) = &mut self.group_inspector {
                    ins.error = Some(e.to_string());
                    self.inspector_coordinator
                        .fail_save(&active_vid, gen, e.to_string());
                    cx.notify();
                }
                return;
            }
        };

        let is_create = orig_name.is_empty();
        let is_rename = orig_name != new_name && !is_create;
        let previous_group_name = orig_name.clone();
        let target_group_name = new_name.clone();
        let active_vault_id = self.active_vault_id.clone();
        let active_vault_id_task = active_vault_id.clone();
        let task = cx.background_executor().spawn(async move {
            let runtime = tokio::runtime::Builder::new_current_thread()
                .build()
                .map_err(|e| e.to_string())?;
            runtime.block_on(async {
                let mut store = HostStore::open_with_key(&db_path, vault_key.as_ref())
                    .await
                    .map_err(|e| e.to_string())?;
                if let Ok(vid) = shellumi_core::VaultId::new(&active_vault_id_task) {
                    store.set_vault_id(vid);
                }
                if is_create {
                    // INSERT, never upsert: a new group must not overwrite existing defaults.
                    if store
                        .get_group(&group.name)
                        .await
                        .map_err(|e| e.to_string())?
                        .is_some()
                    {
                        return Err("A group with this name already exists.".into());
                    }
                    store
                        .save_group_with_links(None, &group)
                        .await
                        .map_err(|e| e.to_string())?;
                } else {
                    let mut group = group;
                    let existing = store
                        .get_group(&orig_name)
                        .await
                        .map_err(|e| e.to_string())?;
                    // Tags are not editable in this inspector; preserve them on edit/rename.
                    if let Some(existing) = &existing {
                        group.tags.clone_from(&existing.tags);
                    }
                    if is_rename {
                        if !store
                            .rename_group(&orig_name, &group)
                            .await
                            .map_err(|e| e.to_string())?
                        {
                            return Err("The original group no longer exists.".into());
                        }
                    } else if existing.is_some() {
                        if !store
                            .save_group_with_links(Some(&orig_name), &group)
                            .await
                            .map_err(|e| e.to_string())?
                        {
                            return Err("The original group no longer exists.".into());
                        }
                    } else {
                        // Materialize defaults for legacy host-only group names.
                        store
                            .save_group_with_links(None, &group)
                            .await
                            .map_err(|e| e.to_string())?;
                    }
                }
                Ok::<(), String>(())
            })
        });

        cx.spawn(async move |app, cx| {
            let res = task.await;
            let _ = app.update(cx, |app, cx| match res {
                Err(err) => {
                    if app
                        .inspector_coordinator
                        .fail_save(&active_vault_id, gen, err.clone())
                    {
                        if let Some(ins) = &mut app.group_inspector {
                            ins.error = Some(err);
                        }
                        tracing::warn!("Group save failed");
                        cx.notify();
                    }
                }
                Ok(()) => {
                    let target = crate::ui::inspector::coordinator::InspectorTarget::Group(Some(
                        target_group_name.clone(),
                    ));
                    let ok = app
                        .inspector_coordinator
                        .complete_save(&active_vault_id, gen, target);
                    if !ok {
                        tracing::warn!(
                            originating_vault = %active_vault_id,
                            current_vault = %app.active_vault_id,
                            gen = gen,
                            "Discarded stale save completion for group"
                        );
                        return;
                    }

                    app.group_inspector = None;
                    if is_rename
                        && app.selected_group.as_deref() == Some(previous_group_name.as_str())
                    {
                        app.selected_group = Some(target_group_name.clone());
                    }
                    tracing::info!(created = is_create, renamed = is_rename, "Group saved");
                    app.load_hosts(cx);
                    app.desktop_command(shellumi_storage::desktop::Command::Refresh, cx);
                    app.desktop.message =
                        Some(format!("Group '{}' saved successfully", target_group_name));

                    if let Some(req) = app.inspector_coordinator.take_pending_guard() {
                        app.apply_navigation_request(req, None, cx);
                    } else {
                        app.open_group_inspector_mode(
                            &target_group_name,
                            crate::ui::inspector::InspectorMode::View,
                            cx,
                        );
                    }
                    cx.notify();
                }
            });
        })
        .detach();
    }

    pub(crate) fn delete_group_inspector(&mut self, name: &str, cx: &mut Context<Self>) {
        let name_str = name.to_string();
        let target_name = name_str.clone();
        let Some(db_path) = self.active_vault_db_path() else {
            return;
        };
        let active_vault_id = self.active_vault_id.clone();
        let delete_vault_id = active_vault_id.clone();
        let delete_generation = self.vault_load_generation;
        let vault_key = self.active_vault_key();
        let task = cx.background_executor().spawn(async move {
            let runtime = tokio::runtime::Builder::new_current_thread()
                .build()
                .map_err(|e| e.to_string())?;
            runtime.block_on(async {
                let mut store = HostStore::open_with_key(&db_path, vault_key.as_ref())
                    .await
                    .map_err(|e| e.to_string())?;
                if let Ok(vid) = shellumi_core::VaultId::new(&active_vault_id) {
                    store.set_vault_id(vid);
                }
                let deleted = store
                    .delete_group(&target_name)
                    .await
                    .map_err(|e| e.to_string())?;
                if !deleted {
                    return Err(format!("Group '{}' not found", target_name));
                }
                Ok::<(), String>(())
            })
        });
        cx.spawn(async move |app, cx| {
            let res = task.await;
            let _ = app.update(cx, |app, cx| {
                if app.active_vault_id != delete_vault_id
                    || app.vault_load_generation != delete_generation
                {
                    tracing::warn!("Discarded stale group deletion completion");
                    return;
                }
                match res {
                    Ok(()) => {
                        if app.selected_group.as_deref() == Some(name_str.as_str()) {
                            app.selected_group = None;
                        }
                        tracing::info!("Group removed");
                        app.group_inspector = None;
                        app.load_hosts(cx);
                        app.desktop_command(shellumi_storage::desktop::Command::Refresh, cx);
                        app.desktop.message = Some(format!("Group '{}' removed", name_str));
                        app.inspector_coordinator.close();
                    }
                    Err(err) => {
                        if let Some(ins) = &mut app.group_inspector {
                            ins.error = Some(format!("Failed to delete group: {err}"));
                        }
                        app.desktop.message =
                            Some(format!("Failed to delete group '{}': {}", name_str, err));
                    }
                }
                cx.notify();
            });
        })
        .detach();
    }
}

/// An empty field means inheritance. Malformed or out-of-range input is never
/// silently converted into an unset port.
fn group_sync_limitation(server: bool, drive: bool) -> Option<&'static str> {
    if server {
        Some("Shellumi Server cannot yet sync nested groups or Windows group identities. You can still save a flat group with an SSH identity.")
    } else if drive {
        Some("Google Drive cannot yet sync nested groups or Windows group identities. Use a flat group, or turn off Google Drive sync for this vault before adding these settings.")
    } else {
        None
    }
}

fn parse_group_default_port(value: &str) -> Result<Option<u16>, &'static str> {
    let value = value.trim();
    if value.is_empty() {
        return Ok(None);
    }
    match value.parse::<u16>() {
        Ok(port) if port > 0 => Ok(Some(port)),
        _ => Err("Default port must be between 1 and 65535."),
    }
}

#[cfg(test)]
mod tests {
    use super::{group_sync_limitation, parse_group_default_port};

    #[test]
    fn extended_group_guidance_names_the_backend_that_blocks_the_save() {
        assert!(group_sync_limitation(false, false).is_none());
        assert!(group_sync_limitation(true, true)
            .unwrap()
            .contains("Shellumi Server"));
        assert!(group_sync_limitation(false, true)
            .unwrap()
            .contains("Google Drive"));
    }

    #[test]
    fn group_port_validation_distinguishes_inheritance_from_invalid_input() {
        assert_eq!(parse_group_default_port(" "), Ok(None));
        assert_eq!(parse_group_default_port(" 22 "), Ok(Some(22)));
        assert_eq!(parse_group_default_port("65535"), Ok(Some(65535)));
        for value in ["0", "65536", "-1", "ssh", "2 2"] {
            assert!(parse_group_default_port(value).is_err());
        }
    }
}
