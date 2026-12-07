//! Vault creation and remote server enrollment actions.
use super::*;
use shellumi_core::server::{
    AcceptInviteRequest, CreateVaultRequest, LoginRequest, ShellumiServerClient, VaultRecordFormat,
};
use shellumi_core::sync::SystemHttpTransport;
use shellumi_core::{ServerConnectionId, VaultContext, VaultId, VaultLocation};
use shellumi_storage::server_sync::owner_key_setup::stage_new_owner_key_setup;
use shellumi_storage::{VaultServerConnectionRecord, VaultSyncStateRecord};
use uuid::Uuid;

impl Shellumi {
    /// Opens the vault creation modal dialog.
    pub(crate) fn open_create_vault_modal(&mut self, cx: &mut Context<Self>) {
        self.vault_dropdown_open = false;
        if self
            .create_vault_modal
            .as_ref()
            .is_some_and(|modal| modal.is_submitting)
        {
            cx.notify();
            return;
        }
        let server_url = cx.new(|cx| {
            TextInput::new(
                cx,
                "https://shellumi.corp.internal:8443",
                "Server URL (e.g. https://shellumi.corp.internal:8443)",
            )
        });
        let username = cx.new(|cx| TextInput::new(cx, "", "Username or email"));
        let password = cx.new(|cx| TextInput::new(cx, "", "Account password").masked());
        let device_name = cx.new(|cx| {
            let default_name = std::env::var("USER")
                .map(|u| format!("{u}-desktop"))
                .unwrap_or_else(|_| "MacBook-Desktop".to_string());
            TextInput::new(cx, &default_name, "Friendly device name")
        });
        let vault_name =
            cx.new(|cx| TextInput::new(cx, "", "Vault name (e.g. Production Infrastructure)"));
        let vault_passphrase = cx.new(|cx| {
            TextInput::new(cx, "", "Zero-knowledge passphrase (min 12 characters)").masked()
        });
        let local_desc = cx.new(|cx| TextInput::new(cx, "", "Description (optional)"));
        let local_password = cx.new(|cx| {
            TextInput::new(
                cx,
                "",
                "Vault password (min 8 chars, uppercase, lowercase, number, symbol)",
            )
            .masked()
        });
        let local_password_confirm =
            cx.new(|cx| TextInput::new(cx, "", "Confirm vault password").masked());

        self.create_vault_modal = Some(CreateVaultModalState {
            active_tab: CreateVaultModalTab::RemoteServer,
            new_shared_team_vault: false,
            shared_team_invite_input: cx.new(|cx| {
                TextInput::new(cx, "", "Invitation token or assigned vault UUID").masked()
            }),
            server_url_input: server_url,
            username_input: username,
            password_input: password,
            device_name_input: device_name,
            vault_name_input: vault_name,
            vault_passphrase_input: vault_passphrase,
            local_vault_desc_input: local_desc,
            local_vault_password_input: local_password,
            local_vault_password_confirm_input: local_password_confirm,
            remember_in_keychain: false,
            generated_recovery_code: None,
            recovery_code_confirmed: false,
            error: None,
            status_message: None,
            is_testing: false,
            is_submitting: false,
        });
        cx.notify();
    }

    /// Dismisses the vault creation modal dialog.
    pub(crate) fn dismiss_create_vault_modal(&mut self, cx: &mut Context<Self>) {
        if self
            .create_vault_modal
            .as_ref()
            .is_some_and(|modal| modal.is_submitting)
        {
            return;
        }
        self.create_vault_modal = None;
        cx.notify();
    }

    /// Toggles confirmation of having saved the emergency recovery code.
    pub(crate) fn toggle_create_vault_recovery_confirmed(&mut self, cx: &mut Context<Self>) {
        if let Some(modal) = &mut self.create_vault_modal {
            modal.recovery_code_confirmed = !modal.recovery_code_confirmed;
            cx.notify();
        }
    }

    /// Finalizes vault creation after the user confirms saving their recovery code.
    pub(crate) fn finalize_vault_creation(&mut self, cx: &mut Context<Self>) {
        if let Some(modal) = &mut self.create_vault_modal {
            if !modal.recovery_code_confirmed {
                modal.error = Some(
                    "Please confirm that you have saved your recovery code before proceeding."
                        .to_string(),
                );
                cx.notify();
                return;
            }
            self.create_vault_modal = None;
            self.start_storage(false, cx);
            cx.notify();
        }
    }

    /// Switches between Remote Server and Local vault creation tabs.
    pub(crate) fn set_create_vault_tab(
        &mut self,
        tab: CreateVaultModalTab,
        cx: &mut Context<Self>,
    ) {
        if let Some(modal) = &mut self.create_vault_modal {
            if modal.is_submitting {
                return;
            }
            modal.active_tab = tab;
            modal.error = None;
            modal.status_message = None;
            cx.notify();
        }
    }

    /// Toggles the "remember in keychain" checkbox for local vault creation.
    pub(crate) fn toggle_create_vault_remember_keychain(&mut self, cx: &mut Context<Self>) {
        if let Some(modal) = &mut self.create_vault_modal {
            modal.remember_in_keychain = !modal.remember_in_keychain;
            cx.notify();
        }
    }

    /// Opt in to the guarded shared-team format for a new vault only.
    pub(crate) fn toggle_new_shared_team_vault(&mut self, cx: &mut Context<Self>) {
        if let Some(modal) = &mut self.create_vault_modal {
            if modal.is_submitting || modal.is_testing {
                return;
            }
            modal.new_shared_team_vault = !modal.new_shared_team_vault;
            modal.status_message = None;
            modal.error = None;
            cx.notify();
        }
    }

    /// Tests reachability and health of the specified remote Shellumi Server.
    pub(crate) fn test_remote_server_connection(&mut self, cx: &mut Context<Self>) {
        let Some(modal) = &mut self.create_vault_modal else {
            return;
        };

        let server_url = modal.server_url_input.read(cx).value().trim().to_string();
        if server_url.is_empty() {
            modal.error = Some("Server URL cannot be empty.".to_string());
            cx.notify();
            return;
        }

        if !server_url.starts_with("http://") && !server_url.starts_with("https://") {
            modal.error = Some("Server URL must begin with http:// or https://".to_string());
            cx.notify();
            return;
        }

        if modal.is_submitting || modal.is_testing {
            return;
        }
        let new_shared = modal.new_shared_team_vault;
        if new_shared
            && !ShellumiServerClient::<SystemHttpTransport>::valid_shared_team_server_url(
                &server_url,
            )
        {
            modal.error = Some("New shared vaults require a trusted HTTPS server URL.".into());
            cx.notify();
            return;
        }
        modal.is_testing = true;
        modal.error = None;
        modal.status_message = None;
        cx.notify();

        let task = cx.background_executor().spawn(async move {
            let client = ShellumiServerClient::new(&server_url);
            let health = client.health_live().map_err(|e| e.to_string())?;
            let caps = if new_shared {
                client.require_shared_team_setup()
            } else {
                client.capabilities()
            }
            .map_err(|e| e.to_string())?;
            Ok::<_, String>((health, caps))
        });

        cx.spawn(async move |app, cx| {
            let result = task.await;
            let _ = app.update(cx, |app, cx| {
                if let Some(modal) = &mut app.create_vault_modal {
                    modal.is_testing = false;
                    match result {
                        Ok((health, caps)) => {
                            modal.status_message = Some(format!(
                                "Server online: status={} (protocol v{})",
                                health.status, caps.protocol_version
                            ));
                        }
                        Err(e) => {
                            modal.error = Some(format!("Connection test failed: {e}"));
                        }
                    }
                    cx.notify();
                }
            });
        })
        .detach();
    }

    /// Submits vault creation or remote enrollment.
    pub(crate) fn submit_create_vault(&mut self, cx: &mut Context<Self>) {
        let Some(modal) = &mut self.create_vault_modal else {
            return;
        };

        if modal.is_submitting || modal.is_testing {
            return;
        }
        let active_tab = modal.active_tab;
        let Some(db_path) = self.database.clone() else {
            modal.error = Some("Local database is not initialized.".to_string());
            cx.notify();
            return;
        };

        match active_tab {
            CreateVaultModalTab::Local => {
                let vault_name = modal.vault_name_input.read(cx).value().trim().to_string();
                let _desc = modal
                    .local_vault_desc_input
                    .read(cx)
                    .value()
                    .trim()
                    .to_string();
                let password = modal
                    .local_vault_password_input
                    .read(cx)
                    .value()
                    .trim()
                    .to_string();
                let password_confirm = modal
                    .local_vault_password_confirm_input
                    .read(cx)
                    .value()
                    .trim()
                    .to_string();
                let remember_in_keychain = modal.remember_in_keychain;

                if vault_name.is_empty() {
                    modal.error = Some("Vault name cannot be empty.".to_string());
                    cx.notify();
                    return;
                }
                if password.is_empty() {
                    modal.error = Some("Vault password cannot be empty.".to_string());
                    cx.notify();
                    return;
                }
                if password != password_confirm {
                    modal.error =
                        Some("Passwords do not match. Please verify your password.".to_string());
                    cx.notify();
                    return;
                }
                if let Err(err) = shellumi_core::validate_vault_password(&password) {
                    modal.error = Some(format!(
                        "Password does not meet security requirements: {err} (min 8 characters, with uppercase, lowercase, numbers, and symbols)."
                    ));
                    cx.notify();
                    return;
                }

                modal.is_submitting = true;
                modal.error = None;
                modal.status_message = None;
                cx.notify();

                let db_path_clone = db_path.clone();
                let default_key = self.vault_key_for(shellumi_storage::LEGACY_LOCAL_VAULT_ID);
                let task = cx.background_executor().spawn(async move {
                    let now = std::time::SystemTime::now()
                        .duration_since(std::time::UNIX_EPOCH)
                        .unwrap_or_default();
                    let now_secs = now.as_secs();
                    let now_nanos = now.subsec_nanos();
                    let vault_id_str = format!("vlt-{now_secs}-{now_nanos}");
                    let local_vault_id = VaultId::new(&vault_id_str).map_err(|e| e.to_string())?;

                    // 1. Provision random 256-bit DEK, wrap with Argon2id password, and generate recovery code
                    let cred_store = shellumi_core::default_credential_store();
                    let recovery_code = shellumi_core::VaultKey::generate_recovery_code()
                        .map_err(|e| e.to_string())?;
                    let (key, primary_env, recovery_env) =
                        shellumi_core::VaultKeyManager::provision_new_vault(
                            cred_store.as_ref(),
                            &local_vault_id,
                            &password,
                            remember_in_keychain,
                            Some(&recovery_code),
                        )
                        .map_err(|e| e.to_string())?;

                    // 2. Persist portable key envelope manifest BEFORE creating database
                    let manifest = shellumi_core::VaultManifest::new(
                        local_vault_id.as_str().to_string(),
                        vault_name.clone(),
                        primary_env.clone(),
                        recovery_env.clone(),
                        remember_in_keychain,
                    );
                    let manifest_path = data_path::resolve_manifest_file(
                        std::path::Path::new(&db_path_clone),
                        local_vault_id.as_str(),
                    );
                    manifest
                        .save_to_path(&manifest_path)
                        .map_err(|e| format!("Failed to save vault manifest: {e}"))?;

                    // 3. Create separate physical encrypted database for this vault
                    let new_db_path = data_path::resolve_vault_db_file(
                        std::path::Path::new(&db_path_clone),
                        local_vault_id.as_str(),
                    );
                    if let Err(e) = data_path::prepare_parent(&new_db_path) {
                        let _ = std::fs::remove_file(&manifest_path);
                        return Err(e);
                    }
                    let new_db_str = new_db_path
                        .to_str()
                        .ok_or_else(|| "Invalid UTF-8 path for new vault database".to_string())?;
                    let mut new_store = match HostStore::open_with_key(new_db_str, Some(&key)).await
                    {
                        Ok(s) => s,
                        Err(err) => {
                            let _ = std::fs::remove_file(&manifest_path);
                            let _ = std::fs::remove_file(&new_db_path);
                            return Err(format!("Failed to initialize encrypted database: {err}"));
                        }
                    };
                    new_store.set_vault_id(local_vault_id.clone());

                    // 4. Register in default vault registry (default.db)
                    let reg_db_path = data_path::resolve_vault_db_file(
                        std::path::Path::new(&db_path_clone),
                        shellumi_storage::LEGACY_LOCAL_VAULT_ID,
                    );
                    let mut reg_store = match HostStore::open_with_key(
                        reg_db_path.to_str().unwrap(),
                        default_key.as_ref(),
                    )
                    .await
                    {
                        Ok(s) => s,
                        Err(err) => {
                            let _ = std::fs::remove_file(&manifest_path);
                            let _ = std::fs::remove_file(&new_db_path);
                            return Err(format!("Failed to open default registry database: {err}"));
                        }
                    };

                    let context = VaultContext::new(local_vault_id.clone(), VaultLocation::Local);
                    if let Err(e) = reg_store
                        .register_vault_context(&vault_name, &context)
                        .await
                    {
                        let _ = std::fs::remove_file(&manifest_path);
                        let _ = std::fs::remove_file(&new_db_path);
                        return Err(format!("Failed to register vault context: {e}"));
                    }

                    if let Ok(env_json) = serde_json::to_string(&primary_env) {
                        let _ = new_store
                            .save_vault_recovery_envelope(local_vault_id.as_str(), &env_json)
                            .await;
                        let _ = reg_store
                            .save_vault_recovery_envelope(local_vault_id.as_str(), &env_json)
                            .await;
                    }

                    Ok::<_, String>((
                        vault_name,
                        local_vault_id.as_str().to_string(),
                        key,
                        recovery_code,
                    ))
                });

                cx.spawn(async move |app, cx| {
                    let result = task.await;
                    let _ = app.update(cx, |app, cx| match result {
                        Ok((created_name, vault_id, key, recovery_code)) => {
                            app.available_vaults.push(VaultContextSummary {
                                id: vault_id.clone(),
                                name: created_name.clone(),
                                is_remote: false,
                                server_url: None,
                                server_vault_id: None,
                                is_locked: false,
                            });
                            let old_vault = app.active_vault_id.clone();
                            app.close_winrm_windows(&old_vault, cx);
                            app.active_vault = created_name;
                            app.invalidate_invitation_scope();
                            app.active_vault_id = vault_id.clone();
                            app.active_vault_keys.insert(vault_id, key);
                            if let Some(modal) = &mut app.create_vault_modal {
                                modal.is_submitting = false;
                                modal.generated_recovery_code = Some(recovery_code);
                                modal.recovery_code_confirmed = false;
                            }
                            app.load_vault_list(cx);
                            app.load_hosts(cx);
                            app.load_identities(cx);
                            app.load_workspaces(cx);
                            cx.notify();
                        }
                        Err(e) => {
                            if let Some(modal) = &mut app.create_vault_modal {
                                modal.is_submitting = false;
                                modal.error = Some(format!("Failed to create local vault: {e}"));
                                cx.notify();
                            }
                        }
                    });
                })
                .detach();
            }
            CreateVaultModalTab::RemoteServer => {
                let new_shared = modal.new_shared_team_vault;
                let invite = modal
                    .shared_team_invite_input
                    .read(cx)
                    .value()
                    .trim()
                    .to_owned();
                let join_shared = !invite.is_empty();
                if join_shared
                    && (new_shared
                        || invite.len() > 1024
                        || invite.chars().any(char::is_whitespace))
                {
                    modal.error = Some("To join a shared vault, turn off new vault creation and enter its invitation token or exact assigned UUID.".into());
                    cx.notify();
                    return;
                }
                let server_url = modal.server_url_input.read(cx).value().trim().to_string();
                let username = modal.username_input.read(cx).value().trim().to_string();
                let password = modal.password_input.read(cx).value().trim().to_string();
                let device_name = modal.device_name_input.read(cx).value().trim().to_string();
                let vault_name = modal.vault_name_input.read(cx).value().trim().to_string();
                let passphrase = modal
                    .vault_passphrase_input
                    .read(cx)
                    .value()
                    .trim()
                    .to_string();

                if server_url.is_empty() {
                    modal.error = Some("Server URL cannot be empty.".to_string());
                    cx.notify();
                    return;
                }
                if (new_shared || join_shared)
                    && !ShellumiServerClient::<SystemHttpTransport>::valid_shared_team_server_url(
                        &server_url,
                    )
                {
                    modal.error =
                        Some("New shared vaults require a trusted HTTPS server URL.".into());
                    cx.notify();
                    return;
                }
                if username.is_empty() {
                    modal.error = Some("Username or email cannot be empty.".to_string());
                    cx.notify();
                    return;
                }
                if password.is_empty() {
                    modal.error = Some("Password cannot be empty.".to_string());
                    cx.notify();
                    return;
                }
                if vault_name.is_empty() {
                    modal.error = Some("Vault name cannot be empty.".to_string());
                    cx.notify();
                    return;
                }
                if let Err(err) = shellumi_core::validate_vault_password(&passphrase) {
                    modal.error = Some(format!(
                        "Passphrase does not meet security requirements: {err} (min 8 characters, with uppercase, lowercase, numbers, and symbols)."
                    ));
                    cx.notify();
                    return;
                }
                if passphrase.len() < 12 {
                    modal.error = Some(
                        "Passphrase must be at least 12 characters for zero-knowledge security."
                            .to_string(),
                    );
                    cx.notify();
                    return;
                }

                modal.is_submitting = true;
                modal.error = None;
                modal.status_message = None;
                cx.notify();

                let default_key = self.vault_key_for(shellumi_storage::LEGACY_LOCAL_VAULT_ID);
                let task = cx.background_executor().spawn(async move {
                    let mut client = ShellumiServerClient::new(&server_url);
                    let shared_capabilities = if new_shared || join_shared {
                        Some(client.require_shared_team_setup().map_err(|e| e.to_string())?)
                    } else { None };

                    // 1. Authenticate with server
                    let login_resp = client
                        .login(&LoginRequest {
                            identifier: username.clone(),
                            password,
                            device_id: None,
                        })
                        .map_err(|e| format!("Login failed: {e}"))?;

                    client.set_token(login_resp.access_token.clone());

                    let remote_vault_id = if join_shared {
                        let latest = client.require_shared_team_setup().map_err(|_| "The server could not be reverified before accepting the invitation.".to_string())?;
                        if shared_capabilities.as_ref().is_none_or(|before| before.server_instance_id != latest.server_instance_id)
                            || !latest.supported_features.iter().any(|feature| feature == shellumi_core::server::STABLE_TEAM_MEMBER_KEY_CAPABILITY)
                        {
                            return Err("The bound Server does not support guarded team member enrollment.".into());
                        }
                        let (id, expected_role) = match Uuid::parse_str(&invite) {
                            Ok(id) if !id.is_nil() => (id, None),
                            Ok(_) => return Err("A real vault UUID is required.".into()),
                            Err(_) => {
                                let accepted = client.accept_invite(&AcceptInviteRequest { invite_token: invite })
                                    .map_err(|_| "Invitation acceptance was not confirmed. If the token was already used, ask the owner for the exact vault UUID, then retry with the same account.".to_string())?;
                                (accepted.vault_id, Some(accepted.role))
                            }
                        };
                        let remote = client.get_vault(id).map_err(|_| "This account does not have access to the selected vault.".to_string())?;
                        if remote.vault_id != id || id.is_nil() || remote.vault_type != "team"
                            || remote.record_format != VaultRecordFormat::StableGroupGraphV1
                            || expected_role.as_deref().is_some_and(|role| role != remote.role)
                            || remote.role.parse::<shellumi_core::TeamRole>().is_err()
                        {
                            return Err("This invitation or UUID is not bound to an authorized stable-format team vault.".into());
                        }
                        id
                    } else {
                    let existing_vaults = client
                        .list_vaults()
                        .map_err(|_| "Unable to verify server vaults".to_string())?
                        .vaults;
                    let matching = existing_vaults.iter()
                        .find(|v| v.encrypted_name.as_deref() == Some(&vault_name));
                    match (new_shared, matching) {
                        (true, Some(_)) => return Err("A vault with this name already exists on the server. New shared setup never attaches by name. Choose a different name or reopen the existing local vault.".into()),
                        (false, Some(vault)) if vault.record_format.is_legacy() => vault.vault_id,
                        (false, Some(_)) => return Err("This name belongs to an existing shared-format vault. Use its enrolled device or invitation to access it.".into()),
                        (shared, None) => {
                            let create_req = CreateVaultRequest {
                                name: Some(vault_name.clone()),
                                encrypted_name: Some(vault_name.clone()),
                                vault_type: if shared { "team" } else { "personal" }.into(),
                            };
                            let new_vault = if shared {
                                client.create_vault_with_record_format(&create_req, VaultRecordFormat::StableGroupGraphV1)
                            } else {
                                client.create_vault(&create_req)
                            }.map_err(|e| format!("Could not confirm vault creation. Check the vault list before retrying: {e}"))?;
                            new_vault.vault_id
                        }
                    }
                    };

                    // 5. Store connection and vault in default registry database
                    let reg_db_path = data_path::resolve_vault_db_file(
                        std::path::Path::new(&db_path),
                        shellumi_storage::LEGACY_LOCAL_VAULT_ID,
                    );
                    let cred_store = shellumi_core::default_credential_store();
                    let mut reg_store = HostStore::open_with_key(
                        reg_db_path.to_str().unwrap(),
                        default_key.as_ref(),
                    )
                    .await
                    .map_err(|e| e.to_string())?;

                    if join_shared {
                        for (_, context) in reg_store.list_vault_contexts().await.map_err(|e| e.to_string())? {
                            if let VaultLocation::Remote { server, server_vault_id } = context.location() {
                                if server_vault_id.as_str() == remote_vault_id.to_string()
                                    && reg_store.get_vault_server_connection(server.as_str()).await.map_err(|e| e.to_string())?
                                        .is_some_and(|conn| conn.base_url.trim_end_matches('/') == server_url.trim_end_matches('/'))
                                {
                                    return Err("This shared vault is already registered on this device. Reopen it from the vault list.".to_string());
                                }
                            }
                        }
                    }
                    let now = std::time::SystemTime::now()
                        .duration_since(std::time::UNIX_EPOCH)
                        .map(|d| d.as_secs() as i64)
                        .unwrap_or(0);

                    let server_inst = client
                        .capabilities()
                        .map_err(|_| "Unable to verify server instance".to_string())?
                        .server_instance_id;
                    if shared_capabilities.as_ref().is_some_and(|before| before.server_instance_id != server_inst) {
                        return Err("The server identity changed during shared vault creation. Setup stopped.".into());
                    }
                    let conn_id = format!("srv-{}", Uuid::new_v4());
                    let conn_record = VaultServerConnectionRecord {
                        id: conn_id.clone(),
                        base_url: server_url,
                        auth_token: Some(login_resp.access_token),
                        refresh_token: Some(login_resp.refresh_token),
                        device_id: None,
                        device_signing_key: None,
                        server_instance_id: Some(server_inst.to_string()),
                        device_agreement_key: None,
                        created_at: now,
                        updated_at: now,
                    };
                    reg_store
                        .save_vault_server_connection_secured(&conn_record, cred_store.as_ref())
                        .await
                        .map_err(|e| e.to_string())?;

                    let local_vault_id =
                        VaultId::new(format!("v-{}", Uuid::new_v4())).map_err(|e| e.to_string())?;
                    let context = VaultContext::new(
                        local_vault_id.clone(),
                        VaultLocation::Remote {
                            server: ServerConnectionId::new(&conn_id).map_err(|e| e.to_string())?,
                            server_vault_id: VaultId::new(remote_vault_id.to_string())
                                .map_err(|e| e.to_string())?,
                        },
                    );
                    reg_store
                        .register_vault_context(&vault_name, &context)
                        .await
                        .map_err(|e| e.to_string())?;

                    // Provision vault key into OS credential store and generate recovery envelope
                    let (key, primary_env, recovery_env) =
                        shellumi_core::VaultKeyManager::provision_new_vault(
                            cred_store.as_ref(),
                            &local_vault_id,
                            &passphrase,
                            true,
                            None,
                        )
                        .map_err(|e| e.to_string())?;

                    let manifest = shellumi_core::VaultManifest::new(
                        local_vault_id.as_str().to_string(),
                        vault_name.clone(),
                        primary_env.clone(),
                        recovery_env,
                        true,
                    );
                    let manifest_path = data_path::resolve_manifest_file(
                        std::path::Path::new(&db_path),
                        local_vault_id.as_str(),
                    );
                    manifest
                        .save_to_path(&manifest_path)
                        .map_err(|e| format!("Failed to save manifest: {e}"))?;

                    // Initialize separate encrypted physical database for remote vault cache
                    let new_db_path = data_path::resolve_vault_db_file(
                        std::path::Path::new(&db_path),
                        local_vault_id.as_str(),
                    );
                    if let Err(e) = data_path::prepare_parent(&new_db_path) {
                        let _ = std::fs::remove_file(&manifest_path);
                        return Err(e);
                    }
                    let mut new_store =
                        match HostStore::open_with_key(new_db_path.to_str().unwrap(), Some(&key))
                            .await
                        {
                            Ok(s) => s,
                            Err(err) => {
                                let _ = std::fs::remove_file(&manifest_path);
                                let _ = std::fs::remove_file(&new_db_path);
                                return Err(format!(
                                    "Failed to initialize encrypted database: {err}"
                                ));
                            }
                        };
                    new_store.set_vault_id(local_vault_id.clone());

                    if let Ok(env_json) = serde_json::to_string(&primary_env) {
                        let _ = new_store
                            .save_vault_recovery_envelope(local_vault_id.as_str(), &env_json)
                            .await;
                        if let Err(e) = reg_store
                            .save_vault_recovery_envelope(local_vault_id.as_str(), &env_json)
                            .await
                        {
                            let _ = std::fs::remove_file(&manifest_path);
                            let _ = std::fs::remove_file(&new_db_path);
                            return Err(e.to_string());
                        }
                    }

                    let sync_state = VaultSyncStateRecord {
                        vault_id: local_vault_id.as_str().to_string(),
                        server_sequence: 0,
                        last_cursor: None,
                        last_synced_at: None,
                        status: "idle".to_string(),
                        error_message: None,
                        active_key_epoch: 1,
                        conflicted_object_id: None,
                        conflict_details: None,
                    };
                    if let Err(e) = reg_store.save_vault_sync_state(&sync_state).await {
                        let _ = std::fs::remove_file(&manifest_path);
                        let _ = std::fs::remove_file(&new_db_path);
                        return Err(e.to_string());
                    }

                    let binding = reg_store
                        .resolve_verified_remote_vault_binding(
                            local_vault_id.as_str(),
                            Some(&conn_id),
                        )
                        .await
                        .map_err(|e| e.to_string())?;
                    if join_shared {
                        shellumi_storage::server_sync::member_key_delivery::mark_joined_team_cache(
                            &reg_store, &new_store, &binding, &client, &key,
                        ).await.map_err(|e| e.to_string())?;
                    }
                    if new_shared {
                        stage_new_owner_key_setup(&reg_store, &new_store, &binding, &key, &client)
                            .await.map_err(|e| format!("Shared vault created, but local key setup could not be saved: {e}"))?;
                    }
                    reg_store.set_vault_id(local_vault_id.clone());
                    let enrolled = reg_store
                        .enroll_initial_connection_device(
                            &binding,
                            &mut client,
                            &vault_name,
                            &device_name,
                            cred_store.as_ref(),
                        )
                        .await
                        .map_err(|e| {
                            if new_shared || join_shared {
                                format!("Shared vault setup is pending device enrollment. Reopen it from the local vault list to continue: {e}")
                            } else {
                                e.to_string()
                            }
                        })?;

                    let joined = join_shared.then(|| shellumi_core::server::compute_key_fingerprint(
                        &enrolled.agreement_public_key
                    ).map(|fp| format!("Device {} enrolled. Ask the vault owner to approve this device and compare fingerprint {} before syncing.", enrolled.device_id, fp)))
                    .transpose().map_err(|_| "The device is enrolled but its fingerprint was not verified.".to_string())?;
                    Ok::<_, String>((vault_name, local_vault_id.as_str().to_string(), key, joined))
                });

                cx.spawn(async move |app, cx| {
                    let result = task.await;
                    let _ = app.update(cx, |app, cx| match result {
                        Ok((created_name, vault_id, key, joined)) => {
                            app.available_vaults.push(VaultContextSummary {
                                id: vault_id.clone(),
                                name: created_name.clone(),
                                is_remote: true,
                                server_url: None,
                                server_vault_id: None,
                                is_locked: false,
                            });
                            let old_vault = app.active_vault_id.clone();
                            app.close_winrm_windows(&old_vault, cx);
                            app.active_vault = created_name;
                            app.invalidate_invitation_scope();
                            app.active_vault_id = vault_id.clone();
                            app.active_vault_keys.insert(vault_id, key);
                            app.shared_desktop_projection = None;
                            app.sync_status = AppSyncStatus::LocalOnly;
                            app.create_vault_modal = None;
                            app.load_vault_list(cx);
                            app.load_hosts(cx);
                            app.load_identities(cx);
                            app.load_workspaces(cx);
                            if app.is_active_vault_remote() {
                                app.sync_active_vault(cx);
                            }
                            if let Some(joined) = joined {
                                app.desktop.message = Some(joined);
                            }
                            cx.notify();
                        }
                        Err(e) => {
                            if let Some(modal) = &mut app.create_vault_modal {
                                modal.is_submitting = false;
                                modal.error = Some(e);
                                cx.notify();
                            }
                        }
                    });
                })
                .detach();
            }
        }
    }
}
