//! Optional, explicit local key decisions for the unlocked default personal vault.
use super::{
    div, notice_card, rgb, AppButton, ButtonVariant, Context, Div, FontWeight, MacTheme,
    NoticeKind, SetupWizardView, WizardPage,
};
use crate::ssh_key_review::{
    persist_review_decision, scan_review_entries, Candidate, ReviewDecision,
};
use gpui::prelude::*;
use shellumi_storage::{HostStore, LEGACY_LOCAL_VAULT_ID};

#[derive(Default)]
pub(super) struct WizardKeyReview {
    entries: Vec<Candidate>,
    scanning: bool,
    request: u64,
    writing: bool,
    import_supported: bool,
    has_imported_key: bool,
    error: Option<&'static str>,
}

impl SetupWizardView {
    pub(super) fn open_ssh_key_review(&mut self, cx: &mut Context<Self>) {
        if !self.controller.navigate_to(WizardPage::SshKeyReview) {
            return;
        }
        self.ssh_key_review.scanning = false;
        self.scan_wizard_ssh_keys(cx);
    }

    pub(super) fn ssh_review_blocks_standard_sync(&self) -> bool {
        self.ssh_key_review.has_imported_key
    }

    pub(super) fn ssh_review_writing(&self) -> bool {
        self.ssh_key_review.writing
    }

    pub(super) fn ssh_review_has_undecided_keys(&self) -> bool {
        self.ssh_key_review.scanning || !self.ssh_key_review.entries.is_empty()
    }

    fn scan_wizard_ssh_keys(&mut self, cx: &mut Context<Self>) {
        if self.controller.current_page != WizardPage::SshKeyReview
            || self.ssh_key_review.scanning
            || self.ssh_key_review.writing
        {
            return;
        }
        let request = self.ssh_key_review.request.wrapping_add(1);
        self.ssh_key_review = WizardKeyReview {
            request,
            has_imported_key: self.ssh_key_review.has_imported_key,
            ..WizardKeyReview::default()
        };
        let Some(key) = self.active_vault_keys.get(LEGACY_LOCAL_VAULT_ID).cloned() else {
            self.ssh_key_review.error =
                Some("Unlock the default personal vault to review keys. You can also review them in Keychain after setup.");
            cx.notify();
            return;
        };
        let database = self.base_dir.join("vaults/default.db");
        self.ssh_key_review.scanning = true;
        let task = cx.background_executor().spawn(async move {
            if !database.is_file() {
                return Err("The default personal vault is not available.");
            }
            let runtime = tokio::runtime::Builder::new_current_thread()
                .build()
                .map_err(|_| "Could not open the vault.")?;
            let (identities, import_supported) = runtime.block_on(async {
                let database = database
                    .to_str()
                    .ok_or("The vault path is not supported.")?;
                let mut store = HostStore::open_with_key(database, Some(&key))
                    .await
                    .map_err(|_| "Could not open the vault.")?;
                store.set_vault_id(
                    shellumi_core::VaultId::new(LEGACY_LOCAL_VAULT_ID)
                        .map_err(|_| "Invalid default vault.")?,
                );
                let identities = store
                    .list_identities()
                    .await
                    .map_err(|_| "Could not read identities. No keys were changed.")?;
                let import_supported = store
                    .supports_vault_host_passwords()
                    .await
                    .map_err(|_| "Could not check the vault's credential settings.")?;
                Ok::<_, &'static str>((identities, import_supported))
            })?;
            let has_imported_key = identities
                .iter()
                .any(|identity| identity.is_imported_ssh_key());
            scan_review_entries(&identities)
                .map(|entries| (entries, import_supported, has_imported_key))
        });
        cx.spawn(async move |view, cx| {
            let result = task.await;
            let _ = view.update(cx, |view, cx| {
                if view.ssh_key_review.request != request {
                    return;
                }
                view.ssh_key_review.scanning = false;
                if view.controller.current_page != WizardPage::SshKeyReview {
                    return;
                }
                match result {
                    Ok((entries, import_supported, has_imported_key)) => {
                        view.ssh_key_review.entries = entries;
                        view.ssh_key_review.import_supported = import_supported;
                        view.ssh_key_review.has_imported_key = has_imported_key;
                    }
                    Err(error) => {
                        tracing::warn!("Could not discover local SSH identities during setup");
                        view.ssh_key_review.error = Some(error);
                    }
                }
                cx.notify();
            });
        })
        .detach();
        cx.notify();
    }

    fn wizard_key_import_enabled(&self, entry: &Candidate) -> bool {
        self.ssh_key_review.import_supported && entry.import_eligible && !self.sync_default_opt_in
    }

    fn decide_wizard_ssh_key(
        &mut self,
        entry: Candidate,
        decision: ReviewDecision,
        cx: &mut Context<Self>,
    ) {
        if self.controller.current_page != WizardPage::SshKeyReview
            || self.ssh_key_review.scanning
            || self.ssh_key_review.writing
            || !self.ssh_key_review.entries.contains(&entry)
            || (decision == ReviewDecision::Import && !self.wizard_key_import_enabled(&entry))
        {
            return;
        }
        let Some(key) = self.active_vault_keys.get(LEGACY_LOCAL_VAULT_ID).cloned() else {
            return;
        };
        let database = self.base_dir.join("vaults/default.db");
        let fingerprint = entry.fingerprint.clone();
        self.ssh_key_review.writing = true;
        self.ssh_key_review.error = None;
        let task = cx.background_executor().spawn(async move {
            let database = database
                .to_str()
                .ok_or("The vault path is not supported.")?;
            persist_review_decision(database, LEGACY_LOCAL_VAULT_ID, Some(key), entry, decision)
        });
        cx.spawn(async move |view, cx| {
            let result = task.await;
            let _ = view.update(cx, |view, cx| {
                view.ssh_key_review.writing = false;
                match result {
                    Ok(()) => {
                        if decision == ReviewDecision::Import {
                            view.ssh_key_review.has_imported_key = true;
                        }
                        view.ssh_key_review
                            .entries
                            .retain(|entry| entry.fingerprint != fingerprint);
                        tracing::info!("Recorded an explicit setup SSH key decision");
                    }
                    Err(error) => {
                        view.ssh_key_review.error = Some(error);
                        tracing::warn!("Could not save an explicit setup SSH key decision");
                    }
                }
                cx.notify();
            });
        })
        .detach();
        cx.notify();
    }

    pub(super) fn render_ssh_key_review(&self, cx: &mut Context<Self>) -> Div {
        let review = &self.ssh_key_review;
        let mut section = div()
            .w_full()
            .min_w_0()
            .flex()
            .flex_col()
            .gap_4()
            .child(div().text_2xl().font_weight(FontWeight::SEMIBOLD).child("Review local SSH keys"))
            .child(div().text_sm().text_color(rgb(MacTheme::TEXT_SECONDARY)).child(
                "Only undecided OpenSSH file keys are listed. Link a file without copying it, explicitly import a supported encrypted key into your default personal vault, or choose Never store. Skipping leaves the keys available for review later.",
            ));
        if let Some(error) = review.error {
            section = section
                .child(notice_card(NoticeKind::Warning, None, error))
                .child(
                    AppButton::new("wizard-ssh-rescan", "Check again", ButtonVariant::Secondary)
                        .on_click(cx.listener(|view, _, _, cx| view.scan_wizard_ssh_keys(cx))),
                );
        }
        if review.scanning {
            return section.child("Checking local keys and saved identities…");
        }
        if review.writing {
            section = section.child("Saving your choice…");
        }
        if review.entries.is_empty() && review.error.is_none() {
            return section.child("No new supported keys need review.");
        }
        for (index, entry) in review.entries.iter().enumerate() {
            let mut buttons = div().flex().flex_wrap().gap_2();
            if !review.writing {
                let choices = [
                    ("Link", "Use on this device", ReviewDecision::Link),
                    ("Import", "Import encrypted key", ReviewDecision::Import),
                    ("Ignore", "Never store", ReviewDecision::Ignore),
                ];
                for (id, label, decision) in choices {
                    if decision == ReviewDecision::Import && !self.wizard_key_import_enabled(entry)
                    {
                        continue;
                    }
                    let entry = entry.clone();
                    buttons = buttons.child(
                        AppButton::new((id, index), label, ButtonVariant::Secondary).on_click(
                            cx.listener(move |view, _, _, cx| {
                                view.decide_wizard_ssh_key(entry.clone(), decision, cx);
                            }),
                        ),
                    );
                }
            }
            section = section.child(
                div()
                    .w_full()
                    .min_w_0()
                    .p_3()
                    .rounded_md()
                    .border_1()
                    .border_color(rgb(MacTheme::SEPARATOR))
                    .bg(rgb(MacTheme::SURFACE))
                    .flex()
                    .flex_col()
                    .gap_2()
                    .child(
                        div()
                            .min_w_0()
                            .truncate()
                            .font_weight(FontWeight::SEMIBOLD)
                            .child(entry.name.clone()),
                    )
                    .child(
                        div()
                            .text_xs()
                            .min_w_0()
                            .text_color(rgb(MacTheme::TEXT_SECONDARY))
                            .child(format!("{} · {}", entry.algorithm, entry.fingerprint)),
                    )
                    .child(buttons),
            );
        }
        section
    }
}
