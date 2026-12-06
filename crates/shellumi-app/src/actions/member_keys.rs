//! Owner's explicit approval of a current shared-vault recipient device.
use super::*;
use shellumi_core::{server::ShellumiServerClient, VaultId};
use shellumi_storage::server_sync::member_key_delivery::{
    deliver_member_key, list_member_key_recipients, MemberKeyRecipient,
};
use std::sync::atomic::Ordering;

impl Shellumi {
    pub(crate) fn refresh_member_key_devices(&mut self, cx: &mut Context<Self>) {
        self.member_key_choices = None;
        self.run_member_key_action(None, cx);
    }

    pub(crate) fn approve_member_key_device(
        &mut self,
        approved: MemberKeyRecipient,
        cx: &mut Context<Self>,
    ) {
        if !self
            .member_key_choices
            .as_ref()
            .is_some_and(|(vault, gen, devices)| {
                vault == &self.active_vault_id
                    && *gen == self.vault_load_generation
                    && devices.contains(&approved)
            })
        {
            self.team_enrollment_error =
                Some("Refresh the authorized member devices before granting access.".into());
            cx.notify();
            return;
        }
        self.run_member_key_action(Some(approved), cx);
    }

    fn run_member_key_action(
        &mut self,
        approved: Option<MemberKeyRecipient>,
        cx: &mut Context<Self>,
    ) {
        if self.team_enrollment_busy || !self.is_active_vault_remote() {
            return;
        }
        let (Some(reg_path), Some(cache_path), Some(local_key)) = (
            self.registry_db_path(),
            self.active_vault_db_path(),
            self.active_vault_key(),
        ) else {
            self.team_enrollment_error = Some("Unlock the selected shared vault first.".into());
            cx.notify();
            return;
        };
        let registry_key = self.vault_key_for(shellumi_storage::LEGACY_LOCAL_VAULT_ID);
        let active = self.active_vault_id.clone();
        let work_vault = active.clone();
        let generation = self.vault_load_generation;
        let scope = self.invitation_generation.clone();
        let scope_generation = scope.load(Ordering::Acquire);
        self.team_enrollment_busy = true;
        self.team_enrollment_error = None;
        cx.notify();
        let task = cx.background_executor().spawn(async move {
            let result = async {
                let registry = HostStore::open_with_key(&reg_path, registry_key.as_ref()).await?;
                let binding = registry
                    .resolve_verified_remote_vault_binding(&work_vault, None)
                    .await?;
                let record = registry
                    .get_vault_server_connection(binding.server_connection_id())
                    .await?
                    .ok_or_else(|| {
                        "The shared vault Server connection is unavailable.".to_string()
                    })?;
                let secret_store = shellumi_core::default_credential_store();
                let token = record
                    .resolve_auth_token(secret_store.as_ref())
                    .ok_or_else(|| "Sign into the bound Shellumi Server first.".to_string())?;
                let mut client = ShellumiServerClient::new(&record.base_url);
                client.set_token(token.expose_secret().to_string());
                let device = record
                    .device_id
                    .as_deref()
                    .and_then(|id| uuid::Uuid::parse_str(id).ok())
                    .ok_or_else(|| "The current device is not enrolled.".to_string())?;
                client.set_device_id(device);
                let mut cache = HostStore::open_with_key(&cache_path, Some(&local_key)).await?;
                cache.set_vault_id(VaultId::new(&work_vault)?);
                if let Some(device) = approved {
                    deliver_member_key(
                        &registry,
                        &cache,
                        &binding,
                        &client,
                        secret_store.as_ref(),
                        &local_key,
                        &device,
                        || scope.load(Ordering::Acquire) == scope_generation,
                    )
                    .await?;
                    Ok(None)
                } else {
                    Ok(Some(
                        list_member_key_recipients(
                            &registry,
                            &cache,
                            &binding,
                            &client,
                            secret_store.as_ref(),
                        )
                        .await?,
                    ))
                }
            }
            .await;
            result
                as Result<Option<Vec<MemberKeyRecipient>>, Box<dyn std::error::Error + Send + Sync>>
        });
        cx.spawn(async move |app, cx| {
            let result = task.await;
            let _ = app.update(cx, |app, cx| {
                app.team_enrollment_busy = false;
                if app.active_vault_id == active && app.vault_load_generation == generation
                    && app.invitation_generation.load(Ordering::Acquire) == scope_generation
                {
                    match result {
                        Ok(Some(devices)) => app.member_key_choices = Some((active, generation, devices)),
                        Ok(None) => app.desktop.message = Some("Server confirmed the key for the selected member device. They can sync the vault now.".into()),
                        Err(error) => {
                            tracing::warn!("Shared member key action failed");
                            app.team_enrollment_error = Some(error.to_string());
                        }
                    }
                }
                cx.notify();
            });
        }).detach();
    }
}
