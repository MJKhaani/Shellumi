//! Device-local, vault-authenticated preferences for explicit single-pane snippet use.
use super::{HostState, SavedSnippet, SessionKind, Shellumi, TerminalPane};
use crate::ui::components::button::{AppButton, ButtonVariant};
use crate::ui::components::form::simple_section;
use gpui::{div, prelude::*, px, Context, Div, ParentElement, Styled};
use serde::{Deserialize, Serialize};
use shellumi_core::{ConnectionProtocol, SshDestination, VaultId, VaultKey};
use shellumi_storage::SavedHost;
use shellumi_ui::components::action_icon::ActionIcon;
use std::io::Read;
use std::path::{Path, PathBuf};

const MAX_TARGETS: usize = 24;
const MAX_FILE_BYTES: u64 = 32 * 1024;
type Targets = Vec<SnippetHostTarget>;

#[derive(Clone, Deserialize, Eq, PartialEq, Serialize)]
struct SnippetHostTarget {
    id: i64,
    protocol: ConnectionProtocol,
    endpoint: SshDestination,
}

impl SnippetHostTarget {
    fn from_host(host: &SavedHost) -> Option<Self> {
        let protocol = host.protocol();
        matches!(
            protocol,
            ConnectionProtocol::Ssh
                | ConnectionProtocol::Mosh
                | ConnectionProtocol::Telnet
                | ConnectionProtocol::Serial
        )
        .then(|| Self {
            id: host.id,
            protocol,
            endpoint: host.destination.clone(),
        })
    }

    fn matches(&self, host: &SavedHost) -> bool {
        Self::from_host(host).as_ref() == Some(self)
    }
}

#[derive(Clone, Eq, PartialEq)]
struct Scope {
    vault: String,
    generation: u64,
    id: i64,
    created_at: String,
}

impl Scope {
    fn address(&self) -> String {
        format!("desktop-snippet-targets-v1:{}:{}", self.id, self.created_at)
    }

    fn path(&self, db: &str) -> PathBuf {
        Path::new(db)
            .with_extension("snippet-targets")
            .join(format!("{}.json", self.id))
    }

    fn load(&self, db: &str, key: &VaultKey) -> Result<Targets, String> {
        let vault = VaultId::new(&self.vault).map_err(|_| "Invalid target vault.")?;
        let file = match std::fs::File::open(self.path(db)) {
            Ok(file) => file,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(vec![]),
            Err(error) => {
                tracing::warn!(kind = ?error.kind(), "Unable to open snippet target preferences");
                return Err("Could not open saved targets.".into());
            }
        };
        let mut bytes = Vec::new();
        file.take(MAX_FILE_BYTES + 1)
            .read_to_end(&mut bytes)
            .map_err(|_| "Could not read saved targets.")?;
        if bytes.len() as u64 > MAX_FILE_BYTES {
            return Err("Saved targets exceed the local size limit.".into());
        }
        let envelope = serde_json::from_slice(&bytes).map_err(|_| "Saved targets are invalid.")?;
        let data = shellumi_core::vault_cipher::VaultCipher::new(key, &vault)
            .decrypt_record(&self.address(), &envelope)
            .map_err(|_| "Saved targets do not belong to this vault or snippet.")?;
        let values: Targets =
            serde_json::from_slice(&data).map_err(|_| "Saved targets are invalid.")?;
        if values.len() > MAX_TARGETS {
            return Err("Too many saved targets.".into());
        }
        Ok(values)
    }

    fn save(&self, db: &str, key: &VaultKey, targets: &[SnippetHostTarget]) -> Result<(), String> {
        if targets.len() > MAX_TARGETS {
            return Err("Too many saved targets.".into());
        }
        let vault = VaultId::new(&self.vault).map_err(|_| "Invalid target vault.")?;
        let encoded = zeroize::Zeroizing::new(
            serde_json::to_vec(targets).map_err(|_| "Could not prepare targets.")?,
        );
        let envelope = shellumi_core::vault_cipher::VaultCipher::new(key, &vault)
            .encrypt_record(&self.address(), &encoded)
            .map_err(|_| "Could not protect saved targets.")?;
        let bytes = serde_json::to_vec(&envelope).map_err(|_| "Could not prepare targets.")?;
        if bytes.len() as u64 > MAX_FILE_BYTES {
            return Err("Saved targets exceed the local size limit.".into());
        }
        crate::app_appearance::save_bytes(&self.path(db), &bytes)
            .map_err(|_| "Could not save target preferences.".into())
    }
}

#[derive(Default)]
pub(crate) struct SnippetTargetState {
    scope: Option<Scope>,
    saved: Targets,
    draft: Option<Targets>,
    busy: bool,
    error: Option<String>,
}

impl Shellumi {
    fn snippet_target_scope(&self, id: i64) -> Option<Scope> {
        if self.is_active_vault_remote()
            || self.unlock_vault_modal.is_some()
            || !self.active_vault_keys.contains_key(&self.active_vault_id)
        {
            return None;
        }
        let snippet = self.snippets.iter().find(|snippet| snippet.id == id)?;
        Some(Scope {
            vault: self.active_vault_id.clone(),
            generation: self.vault_load_generation,
            id,
            created_at: snippet.created_at.clone(),
        })
    }

    pub(crate) fn load_snippet_target_preferences(&mut self, id: i64, cx: &mut Context<Self>) {
        let Some(scope) = self.snippet_target_scope(id) else {
            return;
        };
        if self.snippet_targets.scope.as_ref() == Some(&scope) {
            return;
        }
        let (Some(db), Some(key)) = (
            self.active_vault_db_path(),
            self.active_vault_keys.get(&self.active_vault_id).cloned(),
        ) else {
            return;
        };
        self.snippet_targets = SnippetTargetState {
            scope: Some(scope.clone()),
            busy: true,
            ..Default::default()
        };
        let job_scope = scope.clone();
        let task = cx
            .background_executor()
            .spawn(async move { job_scope.load(&db, &key) });
        cx.spawn(async move |app, cx| {
            let result = task.await;
            let _ = app.update(cx, |app, cx| {
                if app.snippet_target_scope(id).as_ref() != Some(&scope)
                    || app.snippet_targets.scope.as_ref() != Some(&scope)
                {
                    return;
                }
                app.snippet_targets.busy = false;
                match result {
                    Ok(targets) => {
                        app.snippet_targets.saved = targets;
                    }
                    Err(error) => {
                        tracing::warn!("Could not load snippet target preferences");
                        app.snippet_targets.error = Some(error);
                    }
                }
                cx.notify();
            });
        })
        .detach();
    }

    fn change_snippet_target(&mut self, snippet: i64, host: i64, cx: &mut Context<Self>) {
        if self.snippet_target_scope(snippet) != self.snippet_targets.scope
            || self.snippet_targets.busy
        {
            return;
        }
        let HostState::Loaded(hosts) = &self.hosts else {
            return;
        };
        let Some(target) = hosts
            .iter()
            .find(|item| item.id == host)
            .and_then(SnippetHostTarget::from_host)
        else {
            return;
        };
        let Some(draft) = &mut self.snippet_targets.draft else {
            return;
        };
        if draft.contains(&target) {
            draft.retain(|item| item != &target);
        } else if draft.len() < MAX_TARGETS {
            draft.push(target);
        } else {
            self.snippet_targets.error = Some(format!("Choose at most {MAX_TARGETS} targets."));
            cx.notify();
            return;
        }
        self.snippet_targets.error = None;
        cx.notify();
    }

    fn save_snippet_targets(&mut self, id: i64, cx: &mut Context<Self>) {
        let Some(scope) = self.snippet_target_scope(id) else {
            return;
        };
        if self.snippet_targets.scope.as_ref() != Some(&scope) || self.snippet_targets.busy {
            return;
        }
        let (Some(db), Some(key), Some(draft)) = (
            self.active_vault_db_path(),
            self.active_vault_keys.get(&self.active_vault_id).cloned(),
            self.snippet_targets.draft.clone(),
        ) else {
            return;
        };
        self.snippet_targets.busy = true;
        self.snippet_targets.error = None;
        let job_scope = scope.clone();
        let task = cx
            .background_executor()
            .spawn(async move { job_scope.save(&db, &key, &draft).map(|()| draft) });
        cx.spawn(async move |app, cx| {
            let result = task.await;
            let _ = app.update(cx, |app, cx| {
                if app.snippet_target_scope(id).as_ref() != Some(&scope)
                    || app.snippet_targets.scope.as_ref() != Some(&scope)
                {
                    return;
                }
                app.snippet_targets.busy = false;
                match result {
                    Ok(targets) => {
                        tracing::debug!(
                            count = targets.len(),
                            "Saved local snippet target preferences"
                        );
                        app.snippet_targets.saved = targets;
                        app.snippet_targets.draft = None;
                    }
                    Err(error) => {
                        tracing::warn!("Could not save snippet target preferences");
                        app.snippet_targets.error = Some(error);
                    }
                }
                cx.notify();
            });
        })
        .detach();
    }

    pub(crate) fn render_snippet_targets(
        &self,
        snippet: &SavedSnippet,
        cx: &mut Context<Self>,
    ) -> Div {
        let id = snippet.id;
        let state = &self.snippet_targets;
        let mut body = div().flex().flex_col().gap_2();
        if self.is_active_vault_remote()
            || !self.active_vault_keys.contains_key(&self.active_vault_id)
        {
            return simple_section(
                "Targets",
                crate::theme::caption("Saved targets are available in unlocked personal vaults."),
            );
        }
        if self.snippet_target_scope(id) != state.scope {
            return simple_section(
                "Targets",
                AppButton::new(
                    "load-snippet-targets",
                    "Load saved targets",
                    ButtonVariant::Secondary,
                )
                .on_click(
                    cx.listener(move |app, _, _, cx| app.load_snippet_target_preferences(id, cx)),
                ),
            );
        }
        if state.busy && state.draft.is_none() {
            return simple_section("Targets", crate::theme::caption("Loading saved hosts…"));
        }
        if let Some(error) = &state.error {
            body = body.child(crate::ui::components::form::error_notice(error.clone()));
        }
        let available = match &self.hosts {
            HostState::Loaded(hosts) => hosts.as_slice(),
            _ => &[],
        };
        if let Some(draft) = &state.draft {
            let mut list = div()
                .id("snippet-target-hosts")
                .flex()
                .flex_col()
                .items_start()
                .gap_1()
                .max_h(px(185.0))
                .overflow_y_scroll();
            for host in available
                .iter()
                .filter(|host| SnippetHostTarget::from_host(host).is_some())
            {
                let host_id = host.id;
                let selected = draft.iter().any(|target| target.matches(host));
                let label = format!("{} · {}", host.name, host.protocol().display_name());
                let mut button = AppButton::responsive_toolbar(
                    ("snippet-host-target", host_id as u64),
                    if selected {
                        ActionIcon::Confirm
                    } else {
                        ActionIcon::Add
                    }
                    .render(),
                    label,
                    ButtonVariant::Secondary,
                    selected,
                    false,
                );
                if !state.busy {
                    button = button.on_click(cx.listener(move |app, _, _, cx| {
                        app.change_snippet_target(id, host_id, cx);
                    }));
                }
                list = list.child(button);
            }
            body = body
                .child(crate::theme::caption(
                    "Choose saved terminal hosts. This never opens connections.",
                ))
                .child(list);
            if !state.busy {
                body = body.child(
                    div()
                        .flex()
                        .flex_wrap()
                        .gap_1()
                        .child(
                            AppButton::with_icon(
                                "save-snippet-targets",
                                "Save targets",
                                ButtonVariant::Primary,
                                ActionIcon::Save,
                            )
                            .on_click(
                                cx.listener(move |app, _, _, cx| app.save_snippet_targets(id, cx)),
                            ),
                        )
                        .child(
                            AppButton::new(
                                "cancel-snippet-targets",
                                "Cancel",
                                ButtonVariant::Secondary,
                            )
                            .on_click(cx.listener(|app, _, _, cx| {
                                app.snippet_targets.draft = None;
                                app.snippet_targets.error = None;
                                cx.notify();
                            })),
                        ),
                );
            }
        } else {
            let names = state
                .saved
                .iter()
                .filter_map(|target| {
                    available
                        .iter()
                        .find(|host| target.matches(host))
                        .map(|host| host.name.as_str())
                })
                .collect::<Vec<_>>();
            body = body
                .child(crate::theme::caption(if names.is_empty() {
                    "No preferred hosts. You can still choose any open terminal.".to_owned()
                } else {
                    names.join(", ")
                }))
                .child(
                    AppButton::with_icon(
                        "edit-snippet-targets",
                        "Add or edit targets",
                        ButtonVariant::Secondary,
                        ActionIcon::Add,
                    )
                    .on_click(cx.listener(move |app, _, _, cx| {
                        if app.snippet_target_scope(id) != app.snippet_targets.scope
                            || app.snippet_targets.busy
                        {
                            return;
                        }
                        let mut draft = app.snippet_targets.saved.clone();
                        if let HostState::Loaded(hosts) = &app.hosts {
                            draft.retain(|target| hosts.iter().any(|host| target.matches(host)));
                        }
                        app.snippet_targets.draft = Some(draft);
                        cx.notify();
                    })),
                );
        }
        simple_section("Targets · this device", body)
    }

    fn eligible_snippet_pane(&self, pane: &TerminalPane) -> bool {
        pane.vault_id == self.active_vault_id
            && pane.session.is_some()
            && !pane.protects_interactive_input()
            && matches!(
                pane.kind,
                SessionKind::Local
                    | SessionKind::Ssh
                    | SessionKind::Mosh
                    | SessionKind::Telnet
                    | SessionKind::Serial
            )
    }

    fn pane_is_preferred(&self, snippet_id: i64, pane: &TerminalPane) -> bool {
        let state = &self.snippet_targets;
        if state.scope.is_none() || self.snippet_target_scope(snippet_id) != state.scope {
            return false;
        }
        let HostState::Loaded(hosts) = &self.hosts else {
            return false;
        };
        let Some(host) = hosts.iter().find(|host| Some(host.id) == pane.host_id) else {
            return false;
        };
        state.saved.iter().any(|target| target.matches(host))
    }

    pub(crate) fn default_snippet_pane(&self, snippet_id: i64) -> Option<(u64, u64)> {
        // No async load may change an already displayed confirmation target.
        // While loading, leave the target unset until the user chooses a pane.
        if self.snippet_targets.busy
            && self.snippet_target_scope(snippet_id) == self.snippet_targets.scope
        {
            return None;
        }
        let active = self
            .active_tab_idx
            .and_then(|idx| self.tabs.get(idx))
            .and_then(|tab| tab.panes.get(tab.active_pane_idx))
            .filter(|pane| self.eligible_snippet_pane(pane));
        active
            .filter(|pane| self.pane_is_preferred(snippet_id, pane))
            .or_else(|| {
                self.tabs.iter().flat_map(|tab| &tab.panes).find(|pane| {
                    self.eligible_snippet_pane(pane) && self.pane_is_preferred(snippet_id, pane)
                })
            })
            .or(active)
            .map(|pane| (pane.id, pane.session_generation))
    }

    pub(crate) fn render_live_snippet_targets(&self, cx: &mut Context<Self>) -> Div {
        let Some(modal) = &self.snippet_modal else {
            return div();
        };
        let mut list = div()
            .id("snippet-open-targets")
            .flex()
            .flex_col()
            .items_start()
            .gap_1()
            .max_h(px(122.0))
            .overflow_y_scroll();
        let mut panes: Vec<_> = self
            .tabs
            .iter()
            .flat_map(|tab| &tab.panes)
            .filter(|pane| self.eligible_snippet_pane(pane))
            .collect();
        panes.sort_by_key(|pane| !self.pane_is_preferred(modal.snippet_id, pane));
        if panes.is_empty() {
            return simple_section(
                "Target terminal",
                crate::theme::caption(
                    "Open a terminal first. No connection is opened by this preview.",
                ),
            );
        }
        for pane in panes {
            let (pane_id, generation) = (pane.id, pane.session_generation);
            let selected = modal.target_pane_id == Some(pane_id)
                && modal.target_session_generation == generation;
            let label = if self.pane_is_preferred(modal.snippet_id, pane) {
                format!("{} · preferred", pane.name)
            } else {
                pane.name.clone()
            };
            list = list.child(
                AppButton::responsive_toolbar(
                    ("snippet-live-target", pane_id),
                    if selected {
                        ActionIcon::Confirm
                    } else {
                        ActionIcon::Terminal
                    }
                    .render(),
                    label,
                    ButtonVariant::Secondary,
                    selected,
                    false,
                )
                .on_click(cx.listener(move |app, _, _, cx| {
                    let available = app.tabs.iter().flat_map(|tab| &tab.panes).any(|pane| {
                        pane.id == pane_id
                            && pane.session_generation == generation
                            && app.eligible_snippet_pane(pane)
                    });
                    if available {
                        if let Some(modal) = &mut app.snippet_modal {
                            modal.target_pane_id = Some(pane_id);
                            modal.target_session_generation = generation;
                            modal.error = None;
                        }
                        cx.notify();
                    }
                })),
            );
        }
        simple_section("Target terminal", list)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn encrypted_target_preferences_require_the_same_vault_snippet_and_key() {
        let dir = tempfile::tempdir().unwrap();
        let db = dir.path().join("vault.db");
        let db = db.to_str().unwrap();
        let key = VaultKey::generate().unwrap();
        let scope = Scope {
            vault: "personal".into(),
            generation: 0,
            id: 6,
            created_at: "fixture".into(),
        };
        let targets = [SnippetHostTarget {
            id: 1,
            protocol: ConnectionProtocol::Ssh,
            endpoint: SshDestination::new("test-server.invalid", "fixture", 22).unwrap(),
        }];
        assert!(scope.load(db, &key).unwrap().is_empty());
        scope.save(db, &key, &targets).unwrap();
        assert!(scope.load(db, &key).unwrap() == targets);
        assert!(!std::fs::read_to_string(scope.path(db))
            .unwrap()
            .contains("test-server.invalid"));
        assert!(scope.load(db, &VaultKey::generate().unwrap()).is_err());
        let mut other = scope.clone();
        other.vault = "other".into();
        assert!(other.load(db, &key).is_err());
        other.vault = scope.vault.clone();
        other.created_at = "new-record".into();
        assert!(other.load(db, &key).is_err());
    }
}
