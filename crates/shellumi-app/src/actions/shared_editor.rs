//! GPUI editor for typed Server inventory. Storage owns signatures, secrets at rest and sync.
use super::{Context, HostStore, Shellumi, TextInput};
use gpui::{div, prelude::*, px, Div, Entity, SharedString};
use shellumi_core::{
    server::ShellumiServerClient, SecretString, SshDestination, VaultId, VaultKey,
};
use shellumi_storage::{
    server_sync::fenced_inventory::authoring::{
        load_shared_editor, save_shared_edit, EditorRecordKind, SharedEditorSnapshot,
        SharedInventoryEdit,
    },
    StorageError, LEGACY_LOCAL_VAULT_ID,
};
use shellumi_ui::components::{
    button::{AppButton, ButtonVariant},
    form::{
        combo_box, combo_box_option, combo_box_trigger, form_field, required_field, simple_field,
    },
    notice::{notice_card, NoticeKind},
};
use uuid::Uuid;

#[derive(Clone, PartialEq, Eq)]
struct Scope {
    vault: String,
    generation: u64,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Kind {
    Group,
    Identity,
    Rdp,
}

impl Kind {
    fn label(self) -> &'static str {
        match self {
            Self::Group => "Group",
            Self::Identity => "Password identity",
            Self::Rdp => "RDP host",
        }
    }

    fn wire(self) -> EditorRecordKind {
        match self {
            Self::Group => EditorRecordKind::Group,
            Self::Identity => EditorRecordKind::PasswordIdentity,
            Self::Rdp => EditorRecordKind::RdpHost,
        }
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Picker {
    Parent,
    Group,
    Identity,
}

struct Draft {
    kind: Kind,
    id: Uuid,
    revision: u64,
    name: Entity<TextInput>,
    username: Entity<TextInput>,
    hostname: Entity<TextInput>,
    port: Entity<TextInput>,
    domain: Entity<TextInput>,
    password: Entity<TextInput>,
    group: Option<Uuid>,
    identity: Option<Uuid>,
    had_direct_password: bool,
    picker: Option<Picker>,
    confirm_delete: bool,
}

impl Draft {
    fn blank(kind: Kind, cx: &mut Context<Shellumi>) -> Self {
        Self {
            kind,
            id: Uuid::new_v4(),
            revision: 0,
            name: cx.new(|cx| TextInput::new(cx, "", "Display name")),
            username: cx.new(|cx| TextInput::new(cx, "", "Account username")),
            hostname: cx.new(|cx| TextInput::new(cx, "", "DNS hostname or IP address")),
            port: cx.new(|cx| TextInput::new(cx, "3389", "3389")),
            domain: cx.new(|cx| TextInput::new(cx, "", "Optional Windows domain")),
            password: cx.new(|cx| TextInput::new(cx, "", "Shared password").masked()),
            group: None,
            identity: None,
            had_direct_password: false,
            picker: None,
            confirm_delete: false,
        }
    }

    fn clear_password(&self, cx: &mut Context<Shellumi>) {
        self.password.update(cx, TextInput::clear_secret);
    }

    fn to_edit(
        &self,
        snapshot: &SharedEditorSnapshot,
        cx: &Context<Shellumi>,
    ) -> Result<SharedInventoryEdit, &'static str> {
        let id = self.id;
        let revision = self.revision;
        let name = field_text(&self.name, cx);
        if name.is_empty() {
            return Err("Enter a display name.");
        }
        let password = || {
            let text = self.password.read(cx).value();
            (!text.is_empty()).then(|| SecretString::new(text.into()))
        };
        match self.kind {
            Kind::Group => Ok(SharedInventoryEdit::Group {
                id,
                revision,
                name,
                parent: self.group,
                windows_identity: self.identity,
            }),
            Kind::Identity => {
                let username = field_text(&self.username, cx);
                if username.is_empty() {
                    return Err("Enter the shared account username.");
                }
                let password = password();
                if revision == 0 && password.is_none() {
                    return Err("Enter a password for the new shared identity.");
                }
                Ok(SharedInventoryEdit::PasswordIdentity {
                    id,
                    revision,
                    name,
                    username,
                    password,
                })
            }
            Kind::Rdp => {
                let hostname = field_text(&self.hostname, cx);
                let port = parse_rdp_port(&field_text(&self.port, cx))?;
                let username = field_text(&self.username, cx);
                let password = password();
                if self.identity.is_some() && password.is_some() {
                    return Err("Choose a shared identity or enter a direct password, not both.");
                }
                let inherited = account_for_shared_host(snapshot, self.group, self.identity);
                let account = if password.is_some()
                    || (self.had_direct_password && self.identity.is_none())
                    || !username.is_empty()
                {
                    username.as_str()
                } else {
                    inherited
                        .map(|identity| identity.username.as_str())
                        .unwrap_or_default()
                };
                if password.is_none()
                    && self.identity.is_none()
                    && inherited.is_none()
                    && !self.had_direct_password
                {
                    return Err("Enter a direct password or select a group or identity with a shared Windows password.");
                }
                SshDestination::new(&hostname, account, port).map_err(|_| {
                    "Enter a valid hostname and account, or choose a Windows identity."
                })?;
                let domain = field_text(&self.domain, cx);
                Ok(SharedInventoryEdit::RdpHost {
                    id,
                    revision,
                    name,
                    hostname,
                    username,
                    port,
                    windows_domain: (!domain.is_empty()).then_some(domain),
                    group: self.group,
                    identity: self.identity,
                    password,
                })
            }
        }
    }
}

#[derive(Default)]
pub(crate) struct SharedEditorState {
    scope: Option<Scope>,
    snapshot: Option<SharedEditorSnapshot>,
    draft: Option<Draft>,
    notice: Option<(NoticeKind, &'static str)>,
    operation: Option<Uuid>,
}

fn field_text(input: &Entity<TextInput>, cx: &Context<Shellumi>) -> String {
    input.read(cx).value().trim().into()
}

fn parse_rdp_port(text: &str) -> Result<u16, &'static str> {
    text.bytes()
        .all(|byte| byte.is_ascii_digit())
        .then(|| text.parse::<u16>().ok())
        .flatten()
        .filter(|&port| port != 0)
        .ok_or("Enter a port from 1 to 65535.")
}

fn account_for_shared_host(
    snapshot: &SharedEditorSnapshot,
    group: Option<Uuid>,
    explicit_identity: Option<Uuid>,
) -> Option<&shellumi_storage::server_sync::fenced_inventory::authoring::EditorIdentity> {
    let mut current = group;
    if let Some(id) = explicit_identity {
        return snapshot
            .identities
            .iter()
            .find(|identity| identity.id == id);
    }
    // A bounded walk also fails closed if local editor state is invalid.
    for _ in 0..snapshot.groups.len() {
        let group = snapshot
            .groups
            .iter()
            .find(|group| Some(group.id) == current)?;
        if let Some(id) = group.windows_identity {
            return snapshot
                .identities
                .iter()
                .find(|identity| identity.id == id);
        }
        current = group.parent;
    }
    None
}

struct EditorWorker {
    registry_path: String,
    cache_path: String,
    registry_key: VaultKey,
    cache_key: VaultKey,
    vault: String,
}

impl EditorWorker {
    async fn run(
        self,
        edit: Option<SharedInventoryEdit>,
    ) -> Result<SharedEditorSnapshot, &'static str> {
        let registry = HostStore::open_with_key(&self.registry_path, Some(&self.registry_key))
            .await
            .map_err(editor_error)?;
        if registry
            .is_vault_locked(&self.vault)
            .await
            .map_err(editor_error)?
        {
            return Err("Unlock this shared vault and refresh before editing.");
        }
        let binding = registry
            .resolve_verified_remote_vault_binding(&self.vault, None)
            .await
            .map_err(editor_error)?;
        let connection = registry
            .get_vault_server_connection(binding.server_connection_id())
            .await
            .map_err(editor_error)?
            .ok_or("The verified Shellumi Server connection was removed.")?;
        let credentials = shellumi_core::default_credential_store();
        let token = connection
            .resolve_auth_token(credentials.as_ref())
            .ok_or("Sign in to the verified Shellumi Server and refresh.")?;
        let device = connection
            .device_id
            .as_deref()
            .and_then(|id| Uuid::parse_str(id).ok())
            .ok_or("Enroll this device in the shared vault and refresh.")?;
        let mut client = ShellumiServerClient::new(&connection.base_url);
        client.set_token(token.expose_secret().to_owned());
        client.set_device_id(device);
        let mut cache = HostStore::open_with_key(&self.cache_path, Some(&self.cache_key))
            .await
            .map_err(editor_error)?;
        cache.set_vault_id(
            VaultId::new(&self.vault).map_err(|_| "Invalid local shared vault identifier.")?,
        );
        match edit {
            Some(edit) => {
                save_shared_edit(
                    &registry,
                    &mut cache,
                    &binding,
                    &client,
                    credentials.as_ref(),
                    &self.cache_key,
                    edit,
                )
                .await
            }
            None => {
                load_shared_editor(
                    &registry,
                    &mut cache,
                    &binding,
                    &client,
                    credentials.as_ref(),
                    &self.cache_key,
                )
                .await
            }
        }
        .map_err(editor_error)
    }
}

fn editor_error(error: StorageError) -> &'static str {
    // Do not surface server error bodies: a malicious server could echo submitted metadata.
    tracing::warn!("Shared inventory operation rejected or not confirmed");
    if error.is_locked() {
        "Unlock this shared vault and refresh before editing."
    } else if error.is_busy() {
        "The vault is busy. Refresh after the current operation finishes."
    } else {
        "The change was not confirmed. Refresh to check for conflicts, pending changes, invalid group links, or revoked access."
    }
}

impl Shellumi {
    pub(crate) fn clear_shared_inventory_editor(&mut self, cx: &mut Context<Self>) {
        if let Some(form) = self.shared_editor.draft.take() {
            form.clear_password(cx);
        }
        self.shared_editor = SharedEditorState::default();
    }

    fn shared_editor_scope(&self) -> Option<Scope> {
        self.shared_desktop_projection
            .as_ref()
            .filter(|(vault, _)| vault == &self.active_vault_id && self.is_active_vault_remote())
            .map(|(vault, _)| Scope {
                vault: vault.clone(),
                generation: self.vault_load_generation,
            })
    }

    fn edit_shared_inventory(&mut self, edit: Option<SharedInventoryEdit>, cx: &mut Context<Self>) {
        let Some(scope) = self.shared_editor_scope() else {
            return;
        };
        if self.is_server_sync_in_progress || self.shared_editor.operation.is_some() {
            return;
        }
        let (Some(registry_path), Some(cache_path), Some(registry_key), Some(cache_key)) = (
            self.registry_db_path(),
            self.active_vault_db_path(),
            self.vault_key_for(LEGACY_LOCAL_VAULT_ID),
            self.active_vault_key(),
        ) else {
            self.shared_editor.notice = Some((
                NoticeKind::Error,
                "Unlock the vault and personal registry before editing.",
            ));
            self.shared_editor.scope = Some(scope);
            cx.notify();
            return;
        };
        if self.shared_editor.scope.as_ref() != Some(&scope) {
            self.clear_shared_inventory_editor(cx);
            self.shared_editor.scope = Some(scope.clone());
        }
        let operation = Uuid::new_v4();
        self.shared_editor.operation = Some(operation);
        self.shared_editor.notice = None;
        let is_write = edit.is_some();
        tracing::debug!(write = is_write, "Starting scoped shared inventory action");
        let work = EditorWorker {
            registry_path,
            cache_path,
            registry_key,
            cache_key,
            vault: scope.vault.clone(),
        };
        let task = cx.background_executor().spawn(async move {
            let rt = tokio::runtime::Builder::new_current_thread()
                .build()
                .map_err(|_| "Could not start shared inventory synchronization.")?;
            rt.block_on(work.run(edit))
        });
        cx.spawn(async move |app, cx| {
            let result = task.await;
            if app
                .update(cx, |app, cx| {
                    if app.shared_editor.scope.as_ref() != Some(&scope)
                        || app.shared_editor.operation != Some(operation)
                    {
                        return;
                    }
                    app.shared_editor.operation = None;
                    if app.active_vault_id != scope.vault
                        || app.vault_load_generation != scope.generation
                    {
                        app.clear_shared_inventory_editor(cx);
                        cx.notify();
                        return;
                    }
                    match result {
                        Ok(snapshot) => {
                            app.shared_editor.snapshot = Some(snapshot);
                            if let Some(form) = app.shared_editor.draft.take() {
                                form.clear_password(cx);
                            }
                            app.shared_editor.notice = if is_write {
                                Some((NoticeKind::Success, "Shared change verified."))
                            } else {
                                None
                            };
                            app.sync_active_vault(cx);
                        }
                        Err(error) => {
                            app.shared_editor.notice = Some((NoticeKind::Error, error));
                            // A lost response can have committed. Force a fresh read before further edits.
                            app.shared_editor.snapshot = None;
                            if let Some(form) = app.shared_editor.draft.take() {
                                form.clear_password(cx);
                            }
                        }
                    }
                    cx.notify();
                })
                .is_err()
            {
                tracing::debug!("Shared inventory result arrived after application teardown");
            }
        })
        .detach();
        cx.notify();
    }

    fn begin_shared_edit(&mut self, kind: Kind, record: Option<Uuid>, cx: &mut Context<Self>) {
        if self.shared_editor.operation.is_some() || self.is_server_sync_in_progress {
            return;
        }
        let Some(snapshot) = self
            .shared_editor
            .snapshot
            .as_ref()
            .filter(|data| data.can_edit)
        else {
            return;
        };
        if self.shared_editor.draft.is_some() {
            self.shared_editor.notice = Some((
                NoticeKind::Warning,
                "Save or cancel the open form before editing another record.",
            ));
            cx.notify();
            return;
        }
        let mut form = Draft::blank(kind, cx);
        if let Some(record) = record {
            form.id = record;
            let set = |field: &Entity<TextInput>, value: &str, cx: &mut Context<Self>| {
                field.update(cx, |input, cx| input.set_value(value, cx));
            };
            match kind {
                Kind::Group => {
                    let Some(row) = snapshot.groups.iter().find(|row| row.id == record) else {
                        return;
                    };
                    form.revision = row.revision;
                    form.group = row.parent;
                    form.identity = row.windows_identity;
                    set(&form.name, &row.name, cx);
                }
                Kind::Identity => {
                    let Some(row) = snapshot.identities.iter().find(|row| row.id == record) else {
                        return;
                    };
                    form.revision = row.revision;
                    set(&form.name, &row.name, cx);
                    set(&form.username, &row.username, cx);
                }
                Kind::Rdp => {
                    let Some(row) = snapshot.hosts.iter().find(|row| row.id == record) else {
                        return;
                    };
                    form.revision = row.revision;
                    form.group = row.group;
                    form.identity = row.identity;
                    form.had_direct_password = row.has_direct_password;
                    set(&form.name, &row.name, cx);
                    set(&form.username, &row.username, cx);
                    set(&form.hostname, &row.hostname, cx);
                    set(&form.port, &row.port.to_string(), cx);
                    set(
                        &form.domain,
                        row.windows_domain.as_deref().unwrap_or_default(),
                        cx,
                    );
                }
            }
        }
        self.shared_editor.draft = Some(form);
        self.shared_editor.notice = None;
        cx.notify();
    }

    fn submit_shared_inventory_form(&mut self, delete: bool, cx: &mut Context<Self>) {
        if self.shared_editor.operation.is_some() || self.is_server_sync_in_progress {
            return;
        }
        let Some(snapshot) = self
            .shared_editor
            .snapshot
            .as_ref()
            .filter(|data| data.can_edit)
        else {
            return;
        };
        let Some(form) = self.shared_editor.draft.as_ref() else {
            return;
        };
        let edit = if delete {
            if !form.confirm_delete || form.revision == 0 {
                return;
            }
            Ok(SharedInventoryEdit::Delete {
                kind: form.kind.wire(),
                id: form.id,
                revision: form.revision,
            })
        } else {
            form.to_edit(snapshot, cx)
        };
        match edit {
            Ok(edit) => {
                form.clear_password(cx);
                self.edit_shared_inventory(Some(edit), cx);
            }
            Err(error) => {
                self.shared_editor.notice = Some((NoticeKind::Error, error));
                cx.notify();
            }
        }
    }

    fn shared_editor_picker(
        &self,
        form: &Draft,
        snapshot: &SharedEditorSnapshot,
        picker: Picker,
        cx: &mut Context<Self>,
    ) -> Div {
        let (id, label, empty, picked) = match picker {
            Picker::Parent => (
                "parent",
                "Parent group",
                "No parent (root group)",
                form.group,
            ),
            Picker::Group => ("group", "Group", "No group", form.group),
            Picker::Identity if form.kind == Kind::Group => (
                "group-windows-identity",
                "Windows identity",
                "Inherit from parent",
                form.identity,
            ),
            Picker::Identity => (
                "host-windows-identity",
                "Windows identity",
                "Inherit from group or use direct password",
                form.identity,
            ),
        };
        let choices: Vec<(Uuid, String)> = if picker == Picker::Identity {
            snapshot
                .identities
                .iter()
                .map(|option| (option.id, format!("{} ({})", option.name, option.username)))
                .collect()
        } else {
            snapshot
                .groups
                .iter()
                .filter(|group| Some(group.id) != (picker == Picker::Parent).then_some(form.id))
                .map(|option| (option.id, display_group_path(snapshot, option.id)))
                .collect()
        };
        let value = choices
            .iter()
            .find(|(id, _)| Some(*id) == picked)
            .map(|(_, label)| label.clone())
            .unwrap_or_else(|| empty.into());
        let expanded = form.picker == Some(picker);
        let trigger = combo_box_trigger(
            SharedString::from(format!("shared-editor-{id}")),
            value,
            expanded,
        )
        .on_click(cx.listener(move |app, _, _, cx| {
            if let Some(form) = app.shared_editor.draft.as_mut() {
                form.picker = (form.picker != Some(picker)).then_some(picker);
                cx.notify();
            }
        }));
        let menu = if expanded {
            let mut menu = div()
                .id(SharedString::from(format!("shared-editor-{id}-choices")))
                .child(
                    combo_box_option("no-choice", empty, picked.is_none()).on_click(cx.listener(
                        move |app, _, _, cx| app.choose_shared_inventory_link(picker, None, cx),
                    )),
                );
            for (uid, label) in choices {
                menu = menu.child(
                    combo_box_option(
                        SharedString::from(uid.to_string()),
                        label,
                        Some(uid) == picked,
                    )
                    .on_click(cx.listener(move |app, _, _, cx| {
                        app.choose_shared_inventory_link(picker, Some(uid), cx)
                    })),
                );
            }
            Some(menu)
        } else {
            None
        };
        simple_field(label, combo_box(trigger, menu, 300.0))
    }

    fn choose_shared_inventory_link(
        &mut self,
        picker: Picker,
        selected: Option<Uuid>,
        cx: &mut Context<Self>,
    ) {
        if let Some(form) = self.shared_editor.draft.as_mut() {
            match picker {
                Picker::Parent | Picker::Group => form.group = selected,
                Picker::Identity => form.identity = selected,
            }
            form.picker = None;
            form.confirm_delete = false;
            cx.notify();
        }
    }

    fn shared_editor_form(
        &self,
        form: &Draft,
        snapshot: &SharedEditorSnapshot,
        cx: &mut Context<Self>,
    ) -> Div {
        let mut fields = div()
            .flex()
            .flex_col()
            .gap_2()
            .child(required_field("Display name", form.name.clone()));
        match form.kind {
            Kind::Group => {
                fields = fields
                    .child(self.shared_editor_picker(form, snapshot, Picker::Parent, cx))
                    .child(self.shared_editor_picker(form, snapshot, Picker::Identity, cx));
            }
            Kind::Identity => {
                fields = fields.child(required_field("Account username", form.username.clone()));
            }
            Kind::Rdp => {
                let helper =
                    account_for_shared_host(snapshot, form.group, form.identity).map(|identity| {
                        format!(
                            "Leave blank to use {} from the selected shared identity.",
                            identity.username
                        )
                    });
                fields = fields
                    .child(required_field("Host address", form.hostname.clone()))
                    .child(required_field("RDP port", form.port.clone()))
                    .child(self.shared_editor_picker(form, snapshot, Picker::Group, cx))
                    .child(self.shared_editor_picker(form, snapshot, Picker::Identity, cx))
                    .child(form_field(
                        "Account username",
                        helper.is_none(),
                        form.username.clone(),
                        None::<String>,
                        helper,
                    ))
                    .child(simple_field("Windows domain", form.domain.clone()));
            }
        }
        if form.kind != Kind::Group {
            let help = match form.kind {
                Kind::Identity if form.revision != 0 => Some("Leave blank to retain the stored password. Changing the account requires a new password."),
                Kind::Rdp if form.had_direct_password => Some("Leave blank to retain the direct password for the same endpoint and account."),
                Kind::Rdp => Some("Leave blank when using a shared Windows identity."),
                _ => None,
            };
            fields = fields.child(form_field(
                "Shared password",
                form.kind == Kind::Identity && form.revision == 0,
                form.password.clone(),
                None::<&str>,
                help,
            ));
        }
        if form.confirm_delete {
            fields = fields.child(notice_card(NoticeKind::Warning, None,
                "Delete this shared record for all members? The vault will refuse to remove a record that is still in use."));
        }
        let controls = div()
            .flex()
            .flex_wrap()
            .gap_2()
            .child(
                AppButton::new(
                    "shared-editor-save",
                    "Save shared change",
                    ButtonVariant::Primary,
                )
                .on_click(cx.listener(|app, _, _, cx| app.submit_shared_inventory_form(false, cx))),
            )
            .child(
                AppButton::new("shared-editor-cancel", "Cancel", ButtonVariant::Secondary)
                    .on_click(cx.listener(|app, _, _, cx| {
                        if let Some(draft) = app.shared_editor.draft.take() {
                            draft.clear_password(cx);
                        }
                        app.shared_editor.notice = None;
                        cx.notify();
                    })),
            )
            .when(form.revision != 0, |controls| {
                controls.child(
                    AppButton::new(
                        "shared-editor-delete",
                        if form.confirm_delete {
                            "Confirm shared deletion"
                        } else {
                            "Delete…"
                        },
                        ButtonVariant::Secondary,
                    )
                    .on_click(cx.listener(|app, _, _, cx| {
                        if app
                            .shared_editor
                            .draft
                            .as_ref()
                            .is_some_and(|draft| draft.confirm_delete)
                        {
                            app.submit_shared_inventory_form(true, cx);
                        } else if let Some(draft) = app.shared_editor.draft.as_mut() {
                            draft.confirm_delete = true;
                            cx.notify();
                        }
                    })),
                )
            });
        fields.child(controls)
    }

    pub(crate) fn render_shared_inventory_editor(&self, cx: &mut Context<Self>) -> Div {
        let mut pane = div().flex().flex_col().gap_2();
        let scope = self.shared_editor_scope();
        if scope.is_none() {
            return pane;
        }
        pane = pane.child(div().text_sm().child("Shared hosts, groups and identities"));
        if let Some((level, message)) = self
            .shared_editor
            .notice
            .filter(|_| self.shared_editor.scope == scope)
        {
            pane = pane.child(notice_card(level, None, message));
        }
        if self.shared_editor.operation.is_some() || self.is_server_sync_in_progress {
            return pane.child(notice_card(
                NoticeKind::Info,
                None,
                "Verifying shared inventory with Shellumi Server…",
            ));
        }
        if self.shared_editor.draft.is_none() {
            pane = pane.child(
                AppButton::new(
                    "shared-editor-refresh",
                    "Refresh shared inventory",
                    ButtonVariant::Secondary,
                )
                .on_click(cx.listener(|app, _, _, cx| app.edit_shared_inventory(None, cx))),
            );
        }
        let Some(snapshot) = self
            .shared_editor
            .snapshot
            .as_ref()
            .filter(|_| self.shared_editor.scope == scope)
        else {
            return pane;
        };
        if !snapshot.can_edit {
            return pane.child(notice_card(
                NoticeKind::Info,
                None,
                "Your current vault role permits viewing shared inventory, not editing.",
            ));
        }
        if let Some(form) = self.shared_editor.draft.as_ref() {
            pane = pane
                .child(div().text_sm().child(format!(
                    "{} {}",
                    if form.revision == 0 { "New" } else { "Edit" },
                    form.kind.label()
                )))
                .child(self.shared_editor_form(form, snapshot, cx));
        } else {
            let mut controls = div().flex().flex_wrap().gap_2();
            for kind in [Kind::Rdp, Kind::Group, Kind::Identity] {
                controls = controls.child(
                    AppButton::new(
                        SharedString::from(format!("shared-editor-new-{}", kind.label())),
                        format!("New {}", kind.label()),
                        ButtonVariant::Secondary,
                    )
                    .on_click(
                        cx.listener(move |app, _, _, cx| app.begin_shared_edit(kind, None, cx)),
                    ),
                );
            }
            pane = pane.child(controls);
            let mut rows = div()
                .id("shared-editor-records")
                .max_h(px(220.))
                .overflow_y_scroll()
                .flex()
                .flex_col()
                .gap_1();
            for (kind, id, label) in snapshot
                .groups
                .iter()
                .map(|row| (Kind::Group, row.id, display_group_path(snapshot, row.id)))
                .chain(snapshot.identities.iter().map(|row| {
                    (
                        Kind::Identity,
                        row.id,
                        format!("{} ({})", row.name, row.username),
                    )
                }))
                .chain(snapshot.hosts.iter().map(|row| {
                    (
                        Kind::Rdp,
                        row.id,
                        format!("{} ({})", row.name, row.hostname),
                    )
                }))
            {
                rows = rows.child(
                    AppButton::new(
                        SharedString::from(format!("shared-editor-entry-{id}")),
                        format!("{}: {label}", kind.label()),
                        ButtonVariant::Ghost,
                    )
                    .justify_start()
                    .on_click(
                        cx.listener(move |app, _, _, cx| app.begin_shared_edit(kind, Some(id), cx)),
                    ),
                );
            }
            pane = pane.child(rows);
        }
        pane
    }
}

fn display_group_path(snapshot: &SharedEditorSnapshot, group_id: Uuid) -> String {
    let mut current = Some(group_id);
    let mut names = Vec::new();
    for _ in 0..snapshot.groups.len() {
        let Some(group) = snapshot
            .groups
            .iter()
            .find(|group| Some(group.id) == current)
        else {
            break;
        };
        names.push(group.name.as_str());
        current = group.parent;
    }
    names.reverse();
    names.join(" / ")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn shared_editor_validates_rdp_port_before_dispatch() {
        assert_eq!(parse_rdp_port("3389"), Ok(3389));
        assert_eq!(parse_rdp_port("65535"), Ok(65535));
        for invalid in ["", "0", "65536", "-1", "+1", "33 89"] {
            assert!(parse_rdp_port(invalid).is_err());
        }
    }
}
