//! Identities actions.
use super::*;

fn read_private_key_for_vault(path: &str) -> Result<(String, zeroize::Zeroizing<Vec<u8>>), String> {
    let path = if let Some(relative) = path.strip_prefix("~/") {
        crate::data_path::user_home_dir()
            .ok_or("Home folder not found.")?
            .join(relative)
    } else {
        std::path::PathBuf::from(path)
    };
    let path = if path.is_absolute() {
        path
    } else {
        std::env::current_dir()
            .map_err(|_| "Could not resolve the key file path.")?
            .join(path)
    };
    let bytes = crate::ssh_key_review::read_review_key(&path).ok_or_else(|| {
        tracing::warn!("Could not read the SSH private key selected for storage");
        "Could not read the selected SSH private key. Choose a regular OpenSSH key file."
    })?;
    let path = path
        .into_os_string()
        .into_string()
        .map_err(|_| "Invalid key file path.")?;
    Ok((path, bytes))
}

fn inspector_identity_auth_method(
    existing: Option<&shellumi_core::AuthMethod>,
    method: Option<InspectorIdentityMethod>,
    has_key: bool,
    has_password: bool,
    name: &str,
) -> shellumi_core::AuthMethod {
    use shellumi_core::AuthMethod;
    if let Some(method) = existing {
        // Updating an identity’s ordinary fields cannot convert a certificate,
        // agent, or interactive identity into a different credential type.
        return method.clone();
    }
    if method == Some(InspectorIdentityMethod::Agent) {
        AuthMethod::Agent
    } else if has_key {
        AuthMethod::PublicKey {
            key_name: name.into(),
        }
    } else if has_password {
        AuthMethod::Password
    } else {
        AuthMethod::Interactive
    }
}

impl IdentityModalState {
    fn contains_input(&self, field: &Entity<TextInput>) -> bool {
        [
            &self.name,
            &self.username,
            &self.key_path,
            &self.password,
            &self.passphrase,
            &self.tags,
        ]
        .contains(&field)
    }

    fn has_edits(&self, cx: &gpui::App) -> bool {
        self.move_key
            || self.key_storage != IdentityKeyStorage::File
            || self.method != self.baseline.method
            || self.name.read(cx).value() != self.baseline.name
            || self.username.read(cx).value() != self.baseline.username
            || self.key_path.read(cx).value() != self.baseline.key_path
            || self.tags.read(cx).value() != self.baseline.tags
            || !self.password.read(cx).value().is_empty()
            || !self.passphrase.read(cx).value().is_empty()
    }
}

impl Shellumi {
    /// TextInput also notifies for caret, selection and visibility changes.
    /// Only compare actual values belonging to the currently open editor.
    pub(crate) fn reconcile_identity_draft_dirty(
        &mut self,
        changed_input: Option<&Entity<TextInput>>,
        cx: &mut Context<Self>,
    ) {
        use crate::ui::inspector::{InspectorMode, InspectorTarget};
        let Some(active) = self.inspector_coordinator.active() else {
            return;
        };
        if active.vault_id != self.active_vault_id
            || !matches!(active.mode, InspectorMode::Create | InspectorMode::Edit)
            || self.inspector_coordinator.is_saving()
        {
            return;
        }
        let dirty = match &active.target {
            InspectorTarget::Identity(id) => self
                .identity_modal
                .as_ref()
                .filter(|draft| {
                    draft.editing_id == *id
                        && changed_input.is_none_or(|field| draft.contains_input(field))
                })
                .map(|draft| draft.has_edits(cx)),
            InspectorTarget::Group(_) => self.group_inspector.as_ref().and_then(|group| {
                let (_, draft) = group.inline_identity.as_ref()?;
                changed_input
                    .is_none_or(|field| draft.contains_input(field))
                    .then(|| group.inline_base_dirty || draft.has_edits(cx))
            }),
            _ => None,
        };
        if let Some(dirty) = dirty.filter(|dirty| *dirty != active.dirty) {
            self.inspector_coordinator.set_dirty(dirty);
            cx.notify();
        }
    }

    pub(crate) fn open_identity_modal(&mut self, id: Option<i64>, cx: &mut Context<Self>) {
        let method = id.is_none().then_some(InspectorIdentityMethod::Password);
        self.identity_modal = Some(self.build_identity_draft(id, method, cx));
        cx.notify();
    }

    fn build_identity_draft(
        &self,
        id: Option<i64>,
        method: Option<InspectorIdentityMethod>,
        cx: &mut Context<Self>,
    ) -> IdentityModalState {
        let existing = id.and_then(|id_val| self.identities.iter().find(|i| i.id == id_val));
        let name = existing.map(|i| i.name.as_str()).unwrap_or("");
        let user = existing.map(|i| i.username.as_str()).unwrap_or("");
        let key = existing.and_then(|i| i.key_path.as_deref()).unwrap_or("");
        let tags = existing.map(|i| i.tags.join(", ")).unwrap_or_default();

        let name_input =
            cx.new(|cx| TextInput::new(cx, name, "Identity name (e.g. aldaleel ssh key login)"));
        let user_input = cx.new(|cx| TextInput::new(cx, user, "Username (e.g. root)"));
        let key_input = cx.new(|cx| {
            TextInput::new(cx, key, "Key path (e.g. ~/.ssh/id_ed25519)").with_trailing_action()
        });
        let password_input =
            cx.new(|cx| TextInput::new(cx, "", "Password (leave blank to keep existing)").masked());
        let pass_input = cx
            .new(|cx| TextInput::new(cx, "", "Passphrase (leave blank to keep existing)").masked());
        let tags_input = cx.new(|cx| TextInput::new(cx, &tags, "Tags (comma-separated)"));

        for field in [
            &name_input,
            &user_input,
            &key_input,
            &password_input,
            &pass_input,
            &tags_input,
        ] {
            cx.observe(field, |app, input, cx| {
                app.reconcile_identity_draft_dirty(Some(&input), cx)
            })
            .detach();
        }

        IdentityModalState {
            key_storage: IdentityKeyStorage::File,
            move_key: false,
            method,
            editing_id: id,
            baseline: IdentityDraftBaseline {
                method,
                name: name.to_owned(),
                username: user.to_owned(),
                key_path: key.to_owned(),
                tags,
            },
            name: name_input,
            username: user_input,
            key_path: key_input,
            password: password_input,
            passphrase: pass_input,
            tags: tags_input,
            error: None,
        }
    }

    pub(crate) fn open_group_identity_draft(&mut self, windows: bool, cx: &mut Context<Self>) {
        if self
            .group_inspector
            .as_ref()
            .is_none_or(|ins| ins.inline_identity.is_some())
            || (windows && !self.allows_local_group_links())
        {
            return;
        }
        let draft = self.build_identity_draft(None, None, cx);
        let group_was_dirty = self.inspector_coordinator.is_dirty();
        if let Some(group) = self.group_inspector.as_mut() {
            group.group_picker = None;
            group.inline_base_dirty = group_was_dirty;
            group.inline_identity = Some((windows, draft));
            cx.notify();
        }
    }

    pub(crate) fn cancel_group_identity_draft(&mut self, cx: &mut Context<Self>) {
        if self.inspector_coordinator.is_saving() {
            return;
        }
        if let Some(group) = self.group_inspector.as_mut() {
            if group.inline_identity.take().is_some() {
                self.inspector_coordinator
                    .set_dirty(group.inline_base_dirty);
                cx.notify();
            }
        }
    }

    pub(crate) fn save_group_identity_draft(&mut self, windows: bool, cx: &mut Context<Self>) {
        self.save_inspector_identity(Some(windows), cx);
    }

    pub(crate) fn save_identity_modal(&mut self, cx: &mut Context<Self>) {
        self.save_inspector_identity(None, cx);
    }

    fn save_inspector_identity(&mut self, group_slot: Option<bool>, cx: &mut Context<Self>) {
        if group_slot == Some(true) && !self.allows_local_group_links() {
            return;
        }
        if self.inspector_identity_draft(group_slot).is_none() {
            return;
        }
        let Some(gen) = self.inspector_coordinator.start_save() else {
            return;
        };
        let Some(modal) = self.inspector_identity_draft(group_slot) else {
            return;
        };
        let active_vid = self.active_vault_id.clone();
        let name = modal.name.read(cx).value().trim().to_string();
        let username = modal.username.read(cx).value().trim().to_string();
        let method = modal.method;
        let vault_key_mode = method == Some(InspectorIdentityMethod::Key)
            && modal.key_storage == IdentityKeyStorage::Vault;
        let move_key = modal.move_key;
        let key_path = if method.is_none() || method == Some(InspectorIdentityMethod::Key) {
            modal.key_path.read(cx).value().trim().to_string()
        } else {
            String::new()
        };
        let tags: Vec<String> = modal
            .tags
            .read(cx)
            .value()
            .split(',')
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())
            .collect();
        let editing_id = modal.editing_id;
        let password = if method.is_none() || method == Some(InspectorIdentityMethod::Password) {
            modal.password.read(cx).value().to_string()
        } else {
            String::new()
        };
        let passphrase = if method.is_none() || method == Some(InspectorIdentityMethod::Key) {
            modal.passphrase.read(cx).value().to_string()
        } else {
            String::new()
        };
        let existing = editing_id
            .and_then(|id| self.identities.iter().find(|identity| identity.id == id))
            .cloned();

        if name.is_empty() || username.is_empty() {
            self.fail_inspector_identity_save(
                group_slot,
                &active_vid,
                gen,
                "Identity name and username cannot be empty".into(),
                cx,
            );
            return;
        }
        let method_error = match method {
            Some(InspectorIdentityMethod::Password) if password.is_empty() => {
                Some("Enter the password for this identity.")
            }
            Some(InspectorIdentityMethod::Key) if key_path.is_empty() => {
                Some("Enter the SSH private key path.")
            }
            _ => None,
        };
        let inline_error = match group_slot {
            Some(true) if password.is_empty() => Some("Enter the Windows password."),
            Some(false) if password.is_empty() && key_path.is_empty() => {
                Some("Enter a password or an SSH private key path.")
            }
            Some(false) if !password.is_empty() && !key_path.is_empty() => {
                Some("Choose either a password or a private key, not both.")
            }
            Some(false) if key_path.is_empty() && !passphrase.is_empty() => {
                Some("A key passphrase requires a private key path.")
            }
            _ => None,
        };
        if let Some(error) = method_error.or(inline_error) {
            self.fail_inspector_identity_save(group_slot, &active_vid, gen, error.into(), cx);
            return;
        }

        let auth_method = inspector_identity_auth_method(
            existing.as_ref().map(|identity| &identity.auth_method),
            method,
            !key_path.is_empty(),
            !password.is_empty(),
            &name,
        );
        let mut new_id = shellumi_core::NewIdentity {
            name: name.clone(),
            username: username.clone(),
            auth_method,
            password_secret_ref: existing
                .as_ref()
                .and_then(|identity| identity.password_secret_ref.clone()),
            key_path: if key_path.is_empty() {
                None
            } else {
                Some(key_path)
            },
            passphrase_secret_ref: existing
                .as_ref()
                .and_then(|identity| identity.passphrase_secret_ref.clone()),
            certificate_path: existing
                .as_ref()
                .and_then(|identity| identity.certificate_path.clone()),
            tags,
            comment: existing
                .as_ref()
                .and_then(|identity| identity.comment.clone()),
        };

        let Some(db_path) = self.active_vault_db_path() else {
            self.fail_inspector_identity_save(
                group_slot,
                &active_vid,
                gen,
                "Vault storage is unavailable.".into(),
                cx,
            );
            return;
        };
        let active_vault_id = self.active_vault_id.clone();
        let active_vault_id_task = active_vault_id.clone();
        let vault_key = self.active_vault_key();
        let is_remote = self.is_active_vault_remote();
        cx.notify();
        let task = cx.background_executor().spawn(async move {
            let runtime = tokio::runtime::Builder::new_current_thread()
                .build()
                .map_err(|e| e.to_string())?;
            runtime.block_on(async {
                let mut store = HostStore::open_with_key(&db_path, vault_key.as_ref())
                    .await
                    .map_err(|e| e.to_string())?;
                let vid = shellumi_core::VaultId::new(&active_vault_id_task)
                    .map_err(|e| e.to_string())?;
                store.set_vault_id(vid.clone());
                if vault_key_mode || move_key {
                    let key = vault_key
                        .as_ref()
                        .ok_or("Unlock the vault before changing SSH key storage.")?;
                    let stored_path = if move_key && vault_key_mode {
                        existing
                            .as_ref()
                            .and_then(|identity| identity.key_path.as_deref())
                    } else {
                        new_id.key_path.as_deref()
                    }
                    .ok_or("Choose an SSH private key file.")?;
                    let (path, contents) = read_private_key_for_vault(stored_path)?;
                    return if let Some(old) = existing.as_ref().filter(|_| move_key) {
                        if vault_key_mode {
                            store
                                .move_file_ssh_identity_to_vault(key, old, &contents)
                                .await
                        } else {
                            store
                                .move_vault_ssh_identity_to_file(key, old, &path, &contents)
                                .await
                        }
                    } else {
                        let info =
                            shellumi_core::vault_ssh_key::inspect_portable_ssh_key(&contents)
                                .map_err(|e| e.to_string())?;
                        store
                            .create_vault_ssh_identity(key, new_id, &info.fingerprint, &contents)
                            .await
                    }
                    .map_err(|e| e.to_string());
                }
                if new_id.auth_method == shellumi_core::AuthMethod::Password
                    && (!password.is_empty()
                        || new_id.password_secret_ref.as_deref()
                            == Some(shellumi_storage::VAULT_IDENTITY_PASSWORD_MARKER))
                {
                    let key = vault_key
                        .as_ref()
                        .ok_or("Unlock the vault before saving a password.")?;
                    let password =
                        (!password.is_empty()).then(|| shellumi_core::SecretString::new(password));
                    return store
                        .save_password_identity_in_vault(
                            editing_id,
                            &new_id,
                            key,
                            password.as_ref(),
                        )
                        .await
                        .map_err(|error| error.to_string());
                }
                let credential_store = shellumi_core::default_credential_store();
                let vault_store =
                    shellumi_core::VaultCredentialStore::new(credential_store.as_ref(), &vid);
                let op_id = shellumi_core::VaultCredentialStore::generate_credential_id()
                    .map_err(|e| e.to_string())?;
                let _op_guard = HostStore::acquire_credential_op_guard(&op_id);
                let now_ts = std::time::SystemTime::now()
                    .duration_since(std::time::UNIX_EPOCH)
                    .unwrap_or_default()
                    .as_secs() as i64;

                let mut old_refs: Vec<String> = Vec::new();
                let mut planned_new_refs: Vec<String> = Vec::new();
                let mut staged_secrets: Vec<(String, String)> = Vec::new();

                if !password.is_empty() {
                    return Err("Choose a password-only identity to save a login password.".into());
                }
                if !passphrase.is_empty() {
                    if let Some(prev) = new_id.passphrase_secret_ref.take() {
                        old_refs.push(prev);
                    }
                    let reference = vault_store
                        .plan_unique_ref("identity-passphrase")
                        .map_err(|e| e.to_string())?;
                    planned_new_refs.push(reference.clone());
                    staged_secrets.push((reference.clone(), passphrase.clone()));
                    new_id.passphrase_secret_ref = Some(reference);
                }

                let has_journal = !planned_new_refs.is_empty() || !old_refs.is_empty();
                if has_journal {
                    store
                        .record_credential_operation(&shellumi_storage::CredentialOperationRecord {
                            operation_id: op_id.clone(),
                            vault_id: active_vault_id_task.clone(),
                            target_host_id: None,
                            target_identity_id: editing_id,
                            operation_type: if editing_id.is_some() {
                                "edit_identity".to_string()
                            } else {
                                "create_identity".to_string()
                            },
                            old_refs: old_refs.clone(),
                            planned_new_refs: planned_new_refs.clone(),
                            phase: shellumi_storage::CredentialOpPhase::Planned,
                            cleanup_status: shellumi_storage::CredentialCleanupStatus::Pending,
                            last_error: None,
                            updated_at: now_ts,
                        })
                        .await
                        .map_err(|e| e.to_string())?;
                }

                let mut staged_refs: Vec<String> = Vec::new();
                for (planned_ref, secret) in &staged_secrets {
                    if let Err(error) = vault_store.store_planned(planned_ref, secret) {
                        let mut rollback_ok = true;
                        let mut rollback_err = error.to_string();
                        for r in &staged_refs {
                            if let Err(del_err) = vault_store.delete(r) {
                                rollback_ok = false;
                                rollback_err =
                                    format!("{rollback_err}; rollback delete failed: {del_err}");
                            }
                        }
                        if has_journal {
                            let _ = store
                                .update_credential_operation_phase(
                                    &op_id,
                                    shellumi_storage::CredentialOpPhase::RolledBack,
                                    if rollback_ok {
                                        shellumi_storage::CredentialCleanupStatus::Completed
                                    } else {
                                        shellumi_storage::CredentialCleanupStatus::RetryPending
                                    },
                                    Some(&rollback_err),
                                )
                                .await;
                        }
                        return Err(error.to_string());
                    }
                    staged_refs.push(planned_ref.clone());
                }
                if has_journal && !staged_refs.is_empty() {
                    store
                        .update_credential_operation_phase(
                            &op_id,
                            shellumi_storage::CredentialOpPhase::Staged,
                            shellumi_storage::CredentialCleanupStatus::Pending,
                            None,
                        )
                        .await
                        .map_err(|e| e.to_string())?;
                }

                let result = store
                    .save_identity_with_journal_tx(
                        editing_id,
                        &new_id,
                        if has_journal {
                            Some(op_id.as_str())
                        } else {
                            None
                        },
                        is_remote,
                    )
                    .await
                    .map_err(|e| e.to_string());

                if let Err(ref err_msg) = result {
                    let mut rollback_ok = true;
                    let mut rollback_err = err_msg.clone();
                    for r in &staged_refs {
                        if let Err(del_err) = vault_store.delete(r) {
                            rollback_ok = false;
                            rollback_err =
                                format!("{rollback_err}; rollback delete failed: {del_err}");
                        }
                    }
                    if has_journal {
                        let _ = store
                            .update_credential_operation_phase(
                                &op_id,
                                shellumi_storage::CredentialOpPhase::RolledBack,
                                if rollback_ok {
                                    shellumi_storage::CredentialCleanupStatus::Completed
                                } else {
                                    shellumi_storage::CredentialCleanupStatus::RetryPending
                                },
                                Some(&rollback_err),
                            )
                            .await;
                    }
                } else if has_journal {
                    let mut cleanup_ok = true;
                    let mut cleanup_err = None;
                    for old_r in &old_refs {
                        if !store.is_credential_ref_in_use(old_r).await.unwrap_or(true)
                            && vault_store.validate_reference(old_r).is_ok()
                        {
                            if let Err(e) = vault_store.delete(old_r) {
                                cleanup_ok = false;
                                cleanup_err = Some(e.to_string());
                            }
                        }
                    }
                    let _ = store
                        .update_credential_operation_phase(
                            &op_id,
                            if cleanup_ok {
                                shellumi_storage::CredentialOpPhase::Completed
                            } else {
                                shellumi_storage::CredentialOpPhase::Committed
                            },
                            if cleanup_ok {
                                shellumi_storage::CredentialCleanupStatus::Completed
                            } else {
                                shellumi_storage::CredentialCleanupStatus::RetryPending
                            },
                            cleanup_err.as_deref(),
                        )
                        .await;
                }
                result
            })
        });

        cx.spawn(async move |app, cx| {
            let res = task.await;
            let _ = app.update(cx, |app, cx| {
                let saved_id = match res {
                    Ok(id) => id,
                    Err(err) => {
                        app.fail_inspector_identity_save(
                            group_slot,
                            &active_vault_id,
                            gen,
                            err,
                            cx,
                        );
                        return;
                    }
                };
                if let Some(windows) = group_slot {
                    if !app
                        .inspector_coordinator
                        .complete_inline_save(&active_vault_id, gen)
                    {
                        tracing::warn!("Discarded stale inline identity result");
                        return;
                    }
                    if let Some(group) = &mut app.group_inspector {
                        group.inline_identity = None;
                        if windows {
                            group.windows_identity_id = Some(saved_id);
                        } else {
                            group.identity_id = Some(saved_id);
                        }
                    }
                    app.inspector_mark_dirty(cx);
                    app.load_identities(cx);
                    app.desktop.message =
                        Some("Identity created. Save the group to apply it.".into());
                    if is_remote {
                        let now = std::time::SystemTime::now()
                            .duration_since(std::time::UNIX_EPOCH)
                            .unwrap_or_default()
                            .as_secs();
                        app.sync_scheduler.notify_local_mutation(now);
                    }
                    tracing::info!(windows, "Inline group identity created");
                    cx.notify();
                } else {
                    let target_id = Some(saved_id);
                    let target =
                        crate::ui::inspector::coordinator::InspectorTarget::Identity(target_id);
                    let ok = app
                        .inspector_coordinator
                        .complete_save(&active_vault_id, gen, target);
                    if !ok {
                        tracing::warn!(
                            originating_vault = %active_vault_id,
                            current_vault = %app.active_vault_id,
                            gen = gen,
                            "Discarded stale save completion for identity"
                        );
                        return;
                    }

                    app.identity_modal = None;
                    app.load_identities(cx);
                    app.desktop.message = Some(format!("Identity '{}' saved successfully", name));
                    if app.is_active_vault_remote() {
                        let now = std::time::SystemTime::now()
                            .duration_since(std::time::UNIX_EPOCH)
                            .unwrap_or_default()
                            .as_secs();
                        app.sync_scheduler.notify_local_mutation(now);
                        app.sync_active_vault(cx);
                    }

                    if let Some(req) = app.inspector_coordinator.take_pending_guard() {
                        app.apply_navigation_request(req, None, cx);
                    } else {
                        app.open_identity_inspector_mode(
                            target_id,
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

    fn inspector_identity_draft(&self, slot: Option<bool>) -> Option<&IdentityModalState> {
        match slot {
            Some(windows) => {
                let (slot, draft) = self.group_inspector.as_ref()?.inline_identity.as_ref()?;
                (*slot == windows).then_some(draft)
            }
            None => self.identity_modal.as_ref(),
        }
    }

    fn fail_inspector_identity_save(
        &mut self,
        slot: Option<bool>,
        vault_id: &str,
        generation: u64,
        error: String,
        cx: &mut Context<Self>,
    ) {
        if !self
            .inspector_coordinator
            .fail_save(vault_id, generation, error.clone())
        {
            return;
        }
        let draft = match slot {
            Some(windows) => self.group_inspector.as_mut().and_then(|group| {
                let (slot, draft) = group.inline_identity.as_mut()?;
                (*slot == windows).then_some(draft)
            }),
            None => self.identity_modal.as_mut(),
        };
        if let Some(draft) = draft {
            draft.error = Some(error);
        }
        tracing::warn!("Inspector identity save failed");
        cx.notify();
    }

    pub(crate) fn delete_identity(&mut self, id: i64, cx: &mut Context<Self>) {
        let Some(path) = self.active_vault_db_path() else {
            return;
        };
        let active_vault_id = self.active_vault_id.clone();
        let active_vault_id_task = active_vault_id.clone();
        let vault_key = self.active_vault_key();
        let is_remote = self.is_active_vault_remote();
        let task = cx.background_executor().spawn(async move {
            let runtime = tokio::runtime::Builder::new_current_thread()
                .build()
                .map_err(|error| error.to_string())?;
            runtime.block_on(async {
                let mut store = HostStore::open_with_key(&path, vault_key.as_ref())
                    .await
                    .map_err(|error| error.to_string())?;
                let vid = shellumi_core::VaultId::new(&active_vault_id_task)
                    .map_err(|e| e.to_string())?;
                store.set_vault_id(vid.clone());
                let existing = store.get_identity(id).await.map_err(|e| e.to_string())?;
                let mut old_refs = Vec::new();
                if let Some(ident) = existing {
                    if let Some(r) = ident.password_secret_ref {
                        old_refs.push(r);
                    }
                    if let Some(r) = ident.passphrase_secret_ref {
                        old_refs.push(r);
                    }
                }
                let op_id = shellumi_core::VaultCredentialStore::generate_credential_id()
                    .map_err(|e| e.to_string())?;
                let _op_guard = HostStore::acquire_credential_op_guard(&op_id);
                let has_journal = !old_refs.is_empty();
                if has_journal {
                    let now_ts = std::time::SystemTime::now()
                        .duration_since(std::time::UNIX_EPOCH)
                        .unwrap_or_default()
                        .as_secs() as i64;
                    store
                        .record_credential_operation(&shellumi_storage::CredentialOperationRecord {
                            operation_id: op_id.clone(),
                            vault_id: active_vault_id_task.clone(),
                            target_host_id: None,
                            target_identity_id: Some(id),
                            operation_type: "delete_identity".to_string(),
                            old_refs: old_refs.clone(),
                            planned_new_refs: Vec::new(),
                            phase: shellumi_storage::CredentialOpPhase::Planned,
                            cleanup_status: shellumi_storage::CredentialCleanupStatus::Pending,
                            last_error: None,
                            updated_at: now_ts,
                        })
                        .await
                        .map_err(|e| e.to_string())?;
                }
                let deleted = store
                    .delete_identity_with_journal_tx(
                        id,
                        if has_journal {
                            Some(op_id.as_str())
                        } else {
                            None
                        },
                        is_remote,
                    )
                    .await
                    .map_err(|e| e.to_string())?;
                if !deleted {
                    return Err(format!("Identity with ID {} not found", id));
                }
                if has_journal {
                    let credential_store = shellumi_core::default_credential_store();
                    let vault_store =
                        shellumi_core::VaultCredentialStore::new(credential_store.as_ref(), &vid);
                    let mut cleanup_ok = true;
                    let mut cleanup_err = None;
                    for r in &old_refs {
                        if !store.is_credential_ref_in_use(r).await.unwrap_or(true)
                            && vault_store.validate_reference(r).is_ok()
                        {
                            if let Err(e) = vault_store.delete(r) {
                                cleanup_ok = false;
                                cleanup_err = Some(e.to_string());
                            }
                        }
                    }
                    let _ = store
                        .update_credential_operation_phase(
                            &op_id,
                            if cleanup_ok {
                                shellumi_storage::CredentialOpPhase::Completed
                            } else {
                                shellumi_storage::CredentialOpPhase::Committed
                            },
                            if cleanup_ok {
                                shellumi_storage::CredentialCleanupStatus::Completed
                            } else {
                                shellumi_storage::CredentialCleanupStatus::RetryPending
                            },
                            cleanup_err.as_deref(),
                        )
                        .await;
                }
                Ok::<(), String>(())
            })
        });

        cx.spawn(async move |app, cx| {
            let res = task.await;
            let _ = app.update(cx, |app, cx| {
                match res {
                    Ok(()) => {
                        if app.active_vault_id == active_vault_id {
                            app.load_identities(cx);
                            app.desktop.message = Some("Identity deleted successfully".into());
                            if app.is_active_vault_remote() {
                                let now = std::time::SystemTime::now()
                                    .duration_since(std::time::UNIX_EPOCH)
                                    .unwrap_or_default()
                                    .as_secs();
                                app.sync_scheduler.notify_local_mutation(now);
                                app.sync_active_vault(cx);
                            }
                        }
                    }
                    Err(err) => {
                        app.desktop.message = Some(format!("Failed to delete identity: {err}"));
                    }
                }
                cx.notify();
            });
        })
        .detach();
    }
}

#[cfg(test)]
mod compact_identity_tests {
    use super::*;
    use shellumi_core::AuthMethod;

    #[test]
    fn compact_identity_forms_preserve_existing_methods_and_create_agent_explicitly() {
        let cert = AuthMethod::Certificate {
            cert_path: "example-cert.pub".into(),
            key_path: Some("example-key".into()),
        };
        assert_eq!(
            inspector_identity_auth_method(Some(&cert), None, true, false, "renamed"),
            cert
        );
        assert_eq!(
            inspector_identity_auth_method(
                None,
                Some(InspectorIdentityMethod::Agent),
                false,
                false,
                "agent"
            ),
            AuthMethod::Agent
        );
        assert_eq!(
            inspector_identity_auth_method(
                None,
                Some(InspectorIdentityMethod::Password),
                false,
                true,
                "password"
            ),
            AuthMethod::Password
        );
        assert_eq!(
            inspector_identity_auth_method(
                None,
                Some(InspectorIdentityMethod::Key),
                true,
                false,
                "work"
            ),
            AuthMethod::PublicKey {
                key_name: "work".into()
            }
        );
    }
}
