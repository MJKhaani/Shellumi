//! Review local OpenSSH identities; portable import requires an explicit separate choice.
use gpui::{div, prelude::*, Context, Div, IntoElement, SharedString};
use shellumi_core::{
    identity::openssh_public_fingerprint, vault_ssh_key::inspect_portable_ssh_key, AuthMethod,
    NewIdentity,
};
use shellumi_storage::HostStore;
use std::{
    collections::BTreeSet,
    fs::{self, File},
    io::Read,
    path::{Path, PathBuf},
    sync::Mutex,
};
use zeroize::Zeroizing;

const MAX_KEY_BYTES: usize = 128 * 1024;
const MAX_ENTRIES: usize = 512;
const MAX_IGNORED: usize = 4096;
const LOCAL_KEY_TAG: &str = "Local OpenSSH key: ";
static IGNORE_WRITE: Mutex<()> = Mutex::new(());

#[derive(Clone, Debug, Eq, PartialEq)]
pub(crate) struct Candidate {
    pub(crate) file: PathBuf,
    pub(crate) name: String,
    pub(crate) algorithm: String,
    pub(crate) fingerprint: String,
    pub(crate) import_eligible: bool,
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum ReviewDecision {
    Link,
    Import,
    Ignore,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum ReviewSurface {
    Library,
    NewIdentity,
}

#[derive(Default)]
pub(crate) struct KeyReview {
    entries: Vec<Candidate>,
    expanded: bool,
    identity_expanded: bool,
    scanning: bool,
    writing: bool,
    error: Option<&'static str>,
}

pub(crate) fn read_review_key(path: &Path) -> Option<Zeroizing<Vec<u8>>> {
    let meta = fs::symlink_metadata(path).ok()?;
    if !meta.is_file() || meta.len() > MAX_KEY_BYTES as u64 {
        return None;
    }
    let file = File::open(path).ok()?;
    if !file.metadata().ok()?.is_file() {
        return None;
    }
    let mut secret = Zeroizing::new(Vec::new());
    file.take(MAX_KEY_BYTES as u64 + 1)
        .read_to_end(&mut secret)
        .ok()?;
    (secret.len() <= MAX_KEY_BYTES).then_some(secret)
}

fn candidate(path: &Path) -> Option<Candidate> {
    let name = path.file_name()?.to_str()?;
    if name.chars().any(char::is_control)
        || name.len() > 120
        || path.extension().is_some_and(|ext| ext == "pub")
    {
        return None;
    }
    let secret = read_review_key(path)?;
    let (algorithm, fingerprint) = openssh_public_fingerprint(&secret)?;
    let import_eligible =
        inspect_portable_ssh_key(&secret).is_ok_and(|info| info.fingerprint == fingerprint);
    Some(Candidate {
        file: path.to_owned(),
        name: name.to_owned(),
        algorithm,
        fingerprint,
        import_eligible,
    })
}

fn same_path(left: &Path, right: &Path) -> bool {
    if cfg!(windows) {
        left.to_string_lossy()
            .eq_ignore_ascii_case(&right.to_string_lossy())
    } else {
        left == right
    }
}

fn already_linked(entry: &Candidate, identities: &[shellumi_storage::SavedIdentity]) -> bool {
    identities.iter().any(|id| {
        id.key_path
            .as_deref()
            .is_some_and(|path| same_path(Path::new(path), &entry.file))
            || id
                .comment
                .as_deref()
                .and_then(|comment| comment.strip_prefix(LOCAL_KEY_TAG))
                == Some(entry.fingerprint.as_str())
    })
}

fn ignore_path() -> Result<PathBuf, &'static str> {
    crate::data_path::default_data_dir()
        .map(|dir| dir.join("ignored-local-ssh-keys.json"))
        .map_err(|_| "The Shellumi settings folder is unavailable.")
}

fn read_ignored(path: &Path) -> Result<BTreeSet<String>, &'static str> {
    let meta = match fs::symlink_metadata(path) {
        Ok(meta) if meta.is_file() && meta.len() <= 256 * 1024 => meta,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(BTreeSet::new()),
        _ => return Err("The ignored SSH keys file could not be read."),
    };
    let mut bytes = Vec::new();
    File::open(path)
        .and_then(|file| file.take(meta.len() + 1).read_to_end(&mut bytes))
        .map_err(|_| "The ignored SSH keys file could not be read.")?;
    let values: BTreeSet<String> = serde_json::from_slice(&bytes)
        .map_err(|_| "The ignored SSH keys file could not be read.")?;
    if values.len() > MAX_IGNORED {
        return Err("The ignored SSH keys file is too large.");
    }
    Ok(values)
}

fn remember_ignored(fingerprint: String) -> Result<(), &'static str> {
    let _guard = IGNORE_WRITE
        .lock()
        .map_err(|_| "Could not save your choice.")?;
    let path = ignore_path()?;
    let mut values = read_ignored(&path)?;
    values.insert(fingerprint);
    if values.len() > MAX_IGNORED {
        return Err("The ignored SSH keys file is too large.");
    }
    let data = serde_json::to_string(&values).map_err(|_| "Could not save your choice.")?;
    crate::data_path::prepare_parent(&path).map_err(|_| "Could not save your choice.")?;
    crate::data_path::write_durable_file(&path, &data).map_err(|_| "Could not save your choice.")
}

fn scan(
    home: &Path,
    identities: &[shellumi_storage::SavedIdentity],
    ignored: &BTreeSet<String>,
) -> Result<Vec<Candidate>, &'static str> {
    let files = match fs::read_dir(home.join(".ssh")) {
        Ok(files) => files,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(Vec::new()),
        Err(_) => return Err("OpenSSH key discovery could not read the .ssh folder."),
    };
    let mut entries: Vec<_> = files
        .take(MAX_ENTRIES)
        .flatten()
        .filter_map(|record| candidate(&record.path()))
        .collect();
    entries.sort_by(|a, b| a.name.cmp(&b.name));
    let linked: BTreeSet<_> = entries
        .iter()
        .filter(|entry| already_linked(entry, identities))
        .map(|entry| entry.fingerprint.clone())
        .collect();
    let mut shown = BTreeSet::new();
    entries.retain(|entry| {
        !ignored.contains(&entry.fingerprint)
            && !linked.contains(&entry.fingerprint)
            && shown.insert(entry.fingerprint.clone())
    });
    Ok(entries)
}

pub(crate) fn scan_review_entries(
    identities: &[shellumi_storage::SavedIdentity],
) -> Result<Vec<Candidate>, &'static str> {
    let home = crate::data_path::user_home_dir().ok_or("The home folder is unavailable.")?;
    scan(&home, identities, &read_ignored(&ignore_path()?)?)
}

/// Persist exactly the candidate approved by a user. Call off the UI thread.
pub(crate) fn persist_review_decision(
    database: &str,
    vault_id: &str,
    key: Option<shellumi_core::VaultKey>,
    entry: Candidate,
    decision: ReviewDecision,
) -> Result<(), &'static str> {
    if decision == ReviewDecision::Import
        && (!entry.import_eligible
            || vault_id != shellumi_storage::LEGACY_LOCAL_VAULT_ID
            || key.is_none())
    {
        return Err("Unlock the default personal vault before importing an SSH key.");
    }
    if decision == ReviewDecision::Ignore {
        return remember_ignored(entry.fingerprint);
    }
    if candidate(&entry.file).as_ref() != Some(&entry) {
        return Err("This key changed since it was detected. Refresh and review it again.");
    }
    let user = crate::data_path::user_login_name().ok_or("The OS login name is unavailable.")?;
    let runtime = tokio::runtime::Builder::new_current_thread()
        .build()
        .map_err(|_| "Could not open the vault.")?;
    runtime.block_on(async {
        let mut store = HostStore::open_with_key(database, key.as_ref())
            .await
            .map_err(|_| "Could not open the vault.")?;
        store.set_vault_id(
            shellumi_core::VaultId::new(vault_id).map_err(|_| "Invalid vault.")?,
        );
        let identities = store
            .list_identities()
            .await
            .map_err(|_| "Could not read the vault identities.")?;
        if already_linked(&entry, &identities) {
            return Ok(());
        }
        let available =
            |name: &str| !identities.iter().any(|identity| identity.name == name);
        let name = if available(&entry.name) {
            entry.name.clone()
        } else {
            (2..=100)
                .map(|id| format!("{} ({id})", entry.name))
                .find(|name| available(name))
                .ok_or("Choose a different identity name in Keychain.")?
        };
        if decision == ReviewDecision::Import {
            let key = key.as_ref().ok_or("Unlock the personal vault first.")?;
            let bytes = read_review_key(&entry.file)
                .ok_or("This key changed since it was detected. Refresh and review it again.")?;
            store.import_encrypted_ssh_identity(
                key,
                &name,
                &user,
                &entry.fingerprint,
                &bytes,
            ).await.map_err(|_| {
                tracing::warn!("Could not import the reviewed encrypted SSH key");
                "This key could not be imported. Import requires the encrypted default personal vault with standard sync off and a supported OpenSSH software key."
            })?;
            return Ok(());
        }
        let mut identity = NewIdentity::new(
            &name,
            &user,
            AuthMethod::PublicKey {
                key_name: entry.name,
            },
        )
        .map_err(|_| "This file cannot be added as an identity.")?;
        identity.key_path = Some(
            entry
                .file
                .to_str()
                .ok_or("This file path cannot be saved.")?
                .to_owned(),
        );
        identity.comment = Some(format!("{LOCAL_KEY_TAG}{}", entry.fingerprint));
        store
            .create_identity(&identity)
            .await
            .map_err(|_| "Could not save the local SSH identity.")?;
        Ok(())
    })
}

impl crate::Shellumi {
    pub(crate) fn reset_identity_key_review(&mut self) {
        self.desktop.key_review.identity_expanded = false;
    }

    fn identity_key_review_generation(&self, cx: &gpui::App) -> Option<u64> {
        use crate::ui::inspector::coordinator::{InspectorMode, InspectorTarget};
        let inspector = self.inspector_coordinator.active()?;
        let draft = self.identity_modal.as_ref()?;
        // Selecting SSH key is itself an edit. Review may still create a new
        // identity separately while the actual form has no entered values.
        let no_form_values = [
            &draft.name,
            &draft.username,
            &draft.key_path,
            &draft.password,
            &draft.passphrase,
            &draft.tags,
        ]
        .into_iter()
        .all(|field| field.read(cx).value().is_empty());
        (self.page == Some("Keychain")
            && draft.method == Some(crate::InspectorIdentityMethod::Key)
            && no_form_values
            && !self.inspector_coordinator.is_saving()
            && !self.inspector_coordinator.is_guard_active()
            && inspector.vault_id == self.active_vault_id
            && inspector.target == InspectorTarget::Identity(None)
            && inspector.mode == InspectorMode::Create)
            .then_some(inspector.generation)
    }

    pub(crate) fn scan_local_keys(&mut self, cx: &mut Context<Self>) {
        if self.desktop.key_review.scanning
            || self.desktop.key_review.writing
            || !matches!(self.hosts, crate::HostState::Loaded(_))
        {
            return;
        }
        self.desktop.key_review.scanning = true;
        self.desktop.key_review.error = None;
        let scope = (self.active_vault_id.clone(), self.vault_load_generation);
        let identities = self.identities.clone();
        let task = cx
            .background_executor()
            .spawn(async move { scan_review_entries(&identities) });
        cx.spawn(async move |app, cx| {
            let result = task.await;
            let _ = app.update(cx, |app, cx| {
                if app.active_vault_id != scope.0 || app.vault_load_generation != scope.1 {
                    return;
                }
                let review = &mut app.desktop.key_review;
                review.scanning = false;
                match result {
                    Ok(entries) => review.entries = entries,
                    Err(error) => {
                        tracing::warn!("Could not refresh local OpenSSH key review");
                        review.entries.clear();
                        review.error = Some(error);
                    }
                }
                cx.notify();
            });
        })
        .detach();
    }

    fn decide_local_key(
        &mut self,
        entry: Candidate,
        decision: ReviewDecision,
        surface: ReviewSurface,
        cx: &mut Context<Self>,
    ) {
        let identity_generation = self.identity_key_review_generation(cx);
        if self.page != Some("Keychain")
            || (surface == ReviewSurface::NewIdentity && identity_generation.is_none())
            || !matches!(self.hosts, crate::HostState::Loaded(_))
            || self.desktop.key_review.writing
            || self.desktop.key_review.scanning
            || !self.desktop.key_review.entries.contains(&entry)
        {
            return;
        }
        let Some(database) = self.active_vault_db_path() else {
            return;
        };
        let scope = (self.active_vault_id.clone(), self.vault_load_generation);
        let vault_id = scope.0.clone();
        let key = self.active_vault_key();
        if decision == ReviewDecision::Import
            && (!entry.import_eligible
                || vault_id != shellumi_storage::LEGACY_LOCAL_VAULT_ID
                || key.is_none())
        {
            tracing::warn!("Rejected an ineligible SSH key import request");
            self.desktop.key_review.error =
                Some("Unlock the default personal vault before importing an SSH key.");
            cx.notify();
            return;
        }
        let fingerprint = entry.fingerprint.clone();
        self.desktop.key_review.writing = true;
        self.desktop.key_review.error = None;
        cx.notify();
        let task = cx.background_executor().spawn(async move {
            persist_review_decision(&database, &vault_id, key, entry, decision)
        });
        cx.spawn(async move |app, cx| {
            let result = task.await;
            let _ = app.update(cx, |app, cx| {
                if app.active_vault_id != scope.0 || app.vault_load_generation != scope.1 {
                    return;
                }
                let review = &mut app.desktop.key_review;
                review.writing = false;
                match result {
                    Ok(()) => {
                        review
                            .entries
                            .retain(|entry| entry.fingerprint != fingerprint);
                        tracing::info!("Recorded an SSH key review decision");
                        if decision != ReviewDecision::Ignore {
                            if surface == ReviewSurface::NewIdentity
                                && identity_generation.is_some()
                                && app.identity_key_review_generation(cx) == identity_generation
                            {
                                app.inspector_coordinator.set_dirty(false);
                                app.inspector_close(cx);
                                app.identity_modal = None;
                            }
                            app.load_identities(cx);
                        }
                    }
                    Err(error) => {
                        tracing::warn!("Could not record an SSH key review decision");
                        review.error = Some(error);
                    }
                }
                cx.notify();
            });
        })
        .detach();
    }

    pub(crate) fn render_local_key_review(&self, cx: &mut Context<Self>) -> Option<Div> {
        self.render_key_review(ReviewSurface::Library, cx)
    }

    pub(crate) fn render_identity_key_review(&self, cx: &mut Context<Self>) -> Option<Div> {
        use crate::ui::inspector::coordinator::{InspectorMode, InspectorTarget};
        let inspector = self.inspector_coordinator.active()?;
        if inspector.mode != InspectorMode::Create
            || inspector.target != InspectorTarget::Identity(None)
            || self.identity_modal.as_ref()?.method != Some(crate::InspectorIdentityMethod::Key)
        {
            return None;
        }
        self.render_key_review(ReviewSurface::NewIdentity, cx)
    }

    fn render_key_review(&self, surface: ReviewSurface, cx: &mut Context<Self>) -> Option<Div> {
        use shellumi_ui::components::action_icon::ActionIcon;
        use shellumi_ui::components::button::{AppButton, ButtonSize, ButtonVariant};
        use shellumi_ui::components::notice::{notice_card, NoticeKind};
        let review = &self.desktop.key_review;
        let in_identity = surface == ReviewSurface::NewIdentity;
        let can_review_in_identity = self.identity_key_review_generation(cx).is_some()
            && matches!(self.hosts, crate::HostState::Loaded(_));
        let expanded = if in_identity {
            can_review_in_identity && review.identity_expanded
        } else {
            review.expanded
        };
        if !in_identity && review.entries.is_empty() && review.error.is_none() {
            return None;
        }
        let mut panel = div()
            .id(if in_identity {
                "identity-key-review"
            } else {
                "keychain-key-review"
            })
            .flex()
            .flex_col()
            .gap_2();
        if let Some(error) = review.error {
            panel = panel.child(notice_card(NoticeKind::Error, None, error));
        }
        if in_identity && (!can_review_in_identity || (!expanded && review.entries.is_empty())) {
            panel = panel.child(AppButton::disabled_action(
                "Choose a detected SSH key",
                ButtonSize::Sm,
                Some(ActionIcon::Key),
            ));
            let hint = if review.scanning {
                "Looking for SSH keys…"
            } else if !can_review_in_identity {
                "Detected keys are only available before you fill in the identity form."
            } else {
                "No unreviewed SSH keys found. Browse to choose a file."
            };
            panel = panel.child(crate::theme::caption(hint));
        } else {
            panel = panel.child(
                AppButton::with_icon_sized(
                    "review-local-ssh-keys",
                    SharedString::from(if expanded {
                        "Hide detected SSH keys".into()
                    } else if in_identity {
                        "Choose a detected SSH key".into()
                    } else {
                        format!("Review new SSH keys ({})", review.entries.len())
                    }),
                    ButtonVariant::Secondary,
                    if in_identity {
                        ButtonSize::Sm
                    } else {
                        ButtonSize::Md
                    },
                    ActionIcon::Key,
                )
                .on_click(cx.listener(move |app, _, _, cx| {
                    if in_identity && app.identity_key_review_generation(cx).is_none() {
                        return;
                    }
                    let review = &mut app.desktop.key_review;
                    let expanded = if in_identity {
                        &mut review.identity_expanded
                    } else {
                        &mut review.expanded
                    };
                    *expanded = !*expanded;
                    if in_identity && *expanded {
                        app.scan_local_keys(cx);
                    }
                    cx.notify();
                })),
            );
        }
        if expanded {
            if review.scanning {
                panel = panel.child(notice_card(NoticeKind::Info, None, "Looking for SSH keys…"));
            } else if review.entries.is_empty() && review.error.is_none() {
                panel = panel.child(notice_card(
                    NoticeKind::Info,
                    None,
                    "No unreviewed SSH keys were found.",
                ));
            }
            if in_identity && !review.entries.is_empty() {
                panel = panel.child(notice_card(NoticeKind::Info, None,
                    "Choose a key to create an identity with its filename and your device login. Or leave this list and create an identity with your own name and username below."));
            }
            let import_scope = self.active_vault_id == shellumi_storage::LEGACY_LOCAL_VAULT_ID;
            panel = panel.child(notice_card(NoticeKind::Info, None,
                "Using a key on this device links to the existing file. It does not copy or sync the private key."));
            if import_scope && review.entries.iter().any(|entry| entry.import_eligible) {
                panel = panel.child(notice_card(NoticeKind::Info, None,
                    "Import stores an encrypted copy and includes it in manual credential backups. An existing key passphrase is kept and is not saved. Keys without one are still encrypted in the vault. Team sharing and standard Drive sync are not supported for imported SSH keys."));
            }
            for (idx, entry) in review.entries.iter().enumerate() {
                let link_entry = entry.clone();
                let ignore_entry = entry.clone();
                let description = format!(
                    "{} · {} · {}",
                    entry.name, entry.algorithm, entry.fingerprint
                );
                let mut buttons = div().flex().flex_wrap().gap_2();
                if review.writing || review.scanning {
                    buttons = buttons
                        .child(AppButton::disabled_action(
                            "Use on this device",
                            ButtonSize::Md,
                            Some(ActionIcon::Link),
                        ))
                        .child(AppButton::disabled_action(
                            "Ignore",
                            ButtonSize::Md,
                            Some(ActionIcon::Close),
                        ));
                } else {
                    buttons = buttons
                        .child(
                            AppButton::with_icon(
                                ("use-local-ssh-key", idx),
                                "Use on this device",
                                ButtonVariant::Primary,
                                ActionIcon::Link,
                            )
                            .on_click(cx.listener(
                                move |app, _, _, cx| {
                                    app.decide_local_key(
                                        link_entry.clone(),
                                        ReviewDecision::Link,
                                        surface,
                                        cx,
                                    )
                                },
                            )),
                        )
                        .child(
                            AppButton::with_icon(
                                ("ignore-local-ssh-key", idx),
                                "Ignore",
                                ButtonVariant::Secondary,
                                ActionIcon::Close,
                            )
                            .on_click(cx.listener(
                                move |app, _, _, cx| {
                                    app.decide_local_key(
                                        ignore_entry.clone(),
                                        ReviewDecision::Ignore,
                                        surface,
                                        cx,
                                    )
                                },
                            )),
                        );
                }
                if import_scope && entry.import_eligible {
                    let import_entry = entry.clone();
                    buttons = if review.writing || review.scanning {
                        buttons.child(AppButton::disabled_action(
                            "Import into vault",
                            ButtonSize::Md,
                            Some(ActionIcon::Upload),
                        ))
                    } else {
                        buttons.child(
                            AppButton::with_icon(
                                ("import-local-ssh-key", idx),
                                "Import into vault",
                                ButtonVariant::Secondary,
                                ActionIcon::Upload,
                            )
                            .on_click(cx.listener(
                                move |app, _, _, cx| {
                                    app.decide_local_key(
                                        import_entry.clone(),
                                        ReviewDecision::Import,
                                        surface,
                                        cx,
                                    )
                                },
                            )),
                        )
                    };
                }
                panel = panel.child(
                    div()
                        .flex()
                        .flex_col()
                        .gap_2()
                        .child(notice_card(NoticeKind::Info, None, description))
                        .child(buttons.into_any_element()),
                );
            }
        }
        Some(div().child(panel))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use base64::{engine::general_purpose::STANDARD, Engine};
    use std::io::Write;

    fn fixture(public_value: u8) -> (String, String) {
        fixture_for("ssh-ed25519", public_value)
    }

    fn fixture_for(algorithm: &str, public_value: u8) -> (String, String) {
        let public =
            shellumi_core::identity::encode_openssh_public_key(algorithm, &[public_value; 32]);
        let mut wire = b"openssh-key-v1\0".to_vec();
        let write_string = |out: &mut Vec<u8>, value: &[u8]| {
            out.write_all(&(value.len() as u32).to_be_bytes()).unwrap();
            out.write_all(value).unwrap();
        };
        write_string(&mut wire, b"aes256-ctr");
        write_string(&mut wire, b"bcrypt");
        let mut params = Vec::new();
        write_string(&mut params, &[2; 16]);
        params.extend(16u32.to_be_bytes());
        write_string(&mut wire, &params);
        wire.extend(1u32.to_be_bytes());
        write_string(&mut wire, &public);
        write_string(&mut wire, &[3; 96]);
        (
            format!(
                "-----BEGIN OPENSSH PRIVATE KEY-----\n{}\n-----END OPENSSH PRIVATE KEY-----\n",
                STANDARD
                    .encode(wire)
                    .as_bytes()
                    .chunks(70)
                    .map(|line| std::str::from_utf8(line).unwrap())
                    .collect::<Vec<_>>()
                    .join("\n")
            ),
            shellumi_core::identity::compute_sha256_fingerprint(&public),
        )
    }

    #[test]
    fn fido_key_handles_are_detected_but_not_eligible_for_portable_import() {
        let home = tempfile::tempdir().unwrap();
        let path = home.path().join("id_ed25519_sk");
        let (key, expected) = fixture_for("sk-ssh-ed25519@openssh.com", 7);
        fs::write(&path, key).unwrap();
        let found = candidate(&path).expect("Can inspect a hardware key's public metadata");
        assert_eq!(found.algorithm, "sk-ssh-ed25519@openssh.com");
        assert_eq!(found.fingerprint, expected);
        assert!(!found.import_eligible);
    }

    #[test]
    fn local_ssh_key_review_uses_public_fingerprint_from_encrypted_container() {
        let (key, fingerprint) = fixture(7);
        assert_eq!(
            openssh_public_fingerprint(key.as_bytes()),
            Some(("ssh-ed25519".into(), fingerprint))
        );
        assert!(openssh_public_fingerprint(
            key.lines()
                .take(2)
                .collect::<Vec<_>>()
                .join("\n")
                .as_bytes()
        )
        .is_none());
        assert!(openssh_public_fingerprint(b"ssh-ed25519 this-is-a-public-sidecar").is_none());
    }

    #[test]
    fn local_ssh_key_review_deduplicates_and_ignores_by_fingerprint_across_rename() {
        let home = tempfile::tempdir().unwrap();
        let ssh = home.path().join(".ssh");
        fs::create_dir(&ssh).unwrap();
        let (first, ignored) = fixture(7);
        let (second, expected) = fixture(9);
        fs::write(ssh.join("ignored-copy"), &first).unwrap();
        fs::write(ssh.join("renamed-ignored"), &first).unwrap();
        fs::write(ssh.join("a"), &second).unwrap();
        fs::write(ssh.join("b"), &second).unwrap();
        let entries = scan(home.path(), &[], &BTreeSet::from([ignored])).unwrap();
        assert_eq!(entries.len(), 1);
        assert_eq!(entries[0].name, "a");
        assert_eq!(entries[0].fingerprint, expected);
        assert!(entries[0].import_eligible);
        fs::write(ssh.join("a"), &first).unwrap();
        assert_ne!(candidate(&entries[0].file).as_ref(), entries.first());
    }

    #[test]
    fn local_ssh_key_review_suppresses_existing_identity_fingerprints() {
        let home = tempfile::tempdir().unwrap();
        let ssh = home.path().join(".ssh");
        fs::create_dir(&ssh).unwrap();
        let (key, fingerprint) = fixture(12);
        fs::write(ssh.join("renamed"), key).unwrap();
        let identity = shellumi_storage::SavedIdentity {
            id: 1,
            name: "Previously approved key".into(),
            username: "test".into(),
            auth_method: AuthMethod::PublicKey {
                key_name: "old-name".into(),
            },
            password_secret_ref: None,
            key_path: None,
            passphrase_secret_ref: None,
            certificate_path: None,
            tags: Vec::new(),
            comment: Some(format!("{LOCAL_KEY_TAG}{fingerprint}")),
            created_at: String::new(),
            updated_at: String::new(),
        };
        let shown = scan(home.path(), &[identity], &BTreeSet::new()).unwrap();
        assert!(
            shown.is_empty(),
            "stored fingerprint should not be offered after rename"
        );
    }
}
