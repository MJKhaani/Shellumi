#![cfg_attr(target_os = "windows", windows_subsystem = "windows")]

mod actions;
pub use actions::setup_wizard_controller::inspect_onboarding;
#[cfg(feature = "monitoring-acceptance")]
pub use app_render::{verify_compact_terminal_layout, verify_workspace_divider_drag};
#[cfg(feature = "monitoring-acceptance")]
pub use host_reachability::acceptance::verify_host_logo_heartbeat;
#[cfg(feature = "monitoring-acceptance")]
#[doc(hidden)]
pub use hosts_view::acceptance::{
    verify_alert_blocks_underlying_clicks, verify_command_palette_keyboard,
    verify_host_grid_labels, verify_inventory_editor_discard, verify_inventory_toolbar_layout,
    verify_new_identity_ssh_key_review, verify_session_logs_inventory,
};
pub use shellumi_core::{
    OnboardingRoute, OperationPhase, OperationState, SetupState, SetupStep, SetupWizardMode,
    WizardPage,
};
pub use shellumi_storage::LegacyDiscardEngine;
#[cfg(feature = "monitoring-acceptance")]
#[doc(hidden)]
pub use terminal_resources::graph_acceptance::verify_terminal_resource_line_graphs;
pub use ui::icon::ShellumiAssetSource;
#[cfg(feature = "monitoring-acceptance")]
pub use ui::managed_discovery::verify_managed_discovery_panel;
#[cfg(feature = "monitoring-acceptance")]
#[doc(hidden)]
pub use ui::setup_wizard_window::appearance::acceptance::verify_monitoring_wizard;
pub use ui::setup_wizard_window::SetupWizardView;
#[cfg(feature = "monitoring-acceptance")]
pub use ui::winrm_session::verify_winrm_tab_lifecycle;

pub(crate) struct CreatedInvite {
    pub(crate) scope: InviteScope,
    pub(crate) member_id: String,
    pub(crate) invitation_id: String,
    pub(crate) token: Option<shellumi_core::SecretString>,
    pub(crate) issuing_session: shellumi_core::SecretString,
    pub(crate) expires_at: i64,
    pub(crate) inspector_generation: u64,
}

#[derive(Clone, PartialEq, Eq)]
pub(crate) struct InviteScope {
    binding: shellumi_storage::server_sync::VerifiedRemoteVaultBinding,
    account: uuid::Uuid,
}

mod app_render;
mod askpass;
mod bell_audio;
#[cfg(all(test, target_os = "linux"))]
mod imported_ssh_acceptance;
mod imported_ssh_file;
mod ssh_key_review;
mod ssh_trust;
mod system_tray;

mod connection;
mod data_path;
mod desktop;
#[cfg(target_os = "windows")]
mod desktop_update;
#[cfg(target_os = "windows")]
pub use desktop_update::maybe_run_update_helper;
mod embedded_icons;
mod host_logo;
mod host_reachability;
mod hosts_view;
mod migration_worker;
#[allow(unexpected_cfgs)]
mod native_clipboard;
pub mod session;
mod sftp_controller;
mod sftp_editor;
mod snippet_targets;
mod winrm_host_options;
pub use sftp_editor::{
    byte_to_utf16, range_from_utf16, range_to_utf16, utf16_to_byte, CodeEditorView,
};
mod sftp_transfer;
mod sftp_ui;
mod text_input;
mod theme;
mod ui;
mod vault_rotation;
mod whats_new;

pub use theme::{caption, card, glyph_badge, heading, item, pill, subheader, MacTheme};

use gpui::{
    actions, div, prelude::*, px, rgba, size, App, Application, Bounds, Context, Entity,
    FocusHandle, Focusable, FontWeight, KeyBinding, KeyDownEvent, Window,
};
#[cfg(target_os = "macos")]
use gpui::{Menu, MenuItem, OsAction, SystemMenuType};
use session::{Session, SessionEvent};
#[cfg(test)]
use shellumi_core::ActiveTunnelStatus;
use shellumi_core::{
    build_ssh_tunnel_command, check_dangerous_command, execute_cloud_vault_sync,
    format_duration_hms, generate_bash_hook, generate_fish_hook, generate_zsh_hook,
    list_local_directory, validate_jump_host, AccessoryBarLayout, ActiveTunnelState,
    AnsibleInventoryEngine, AuditAction, AutocompleteContext, AutocompleteEngine,
    BatchExecutionPlan, BatchExecutionSummary, BatchHostStatus, BatchHostTarget, BatchPolicy,
    BatchRunner, BenchmarkReport, BenchmarkRunner, BenchmarkStatus, BroadcastManager,
    BroadcastSafetyCheck, CastPlaybackEngine, CloudProviderConfig, CloudProviderKind,
    CompletionItem, ConflictItemView, ConflictResolutionChoice, ConnectionProtocol,
    DiagnosticStatus, DiagnosticsReport, DiagnosticsRunner, FileEntry, FileKind, ForwardingType,
    GoogleDriveSyncClient, HostExportItem, MobileLifecycleEvent, MobileLifecycleManager,
    MobilePlatform, MobileSessionState, MoshConfig, MultiplayerSession, PaletteAction,
    PaletteCategory, PaletteCommand, PaletteRegistry, PasswordPromptDetector, PasswordPromptKind,
    PathUtils, PlaybackStatus, PortForwardRule, RdpConfig, SerialConfig, SessionRecordingSummary,
    SessionRedactor, SftpClient, SftpConnectOptions, SftpError, SharedVault, SharingAuditRecord,
    SshDestination, SyncCycleResult, SystemHttpTransport, TeamMember, TeamRole, TelnetConfig,
    TransferDirection, TransferQueue, TransferStatus, VirtualAccessoryBar, VirtualKey,
    VirtualKeyModifier, VncConfig, WorkspaceLayout, WorkspaceSession, WorkspaceSessionKind,
};
#[cfg(test)]
use shellumi_core::{
    execute_sync_cycle, prepare_startup_snippet, EncryptedEnvelope, StartupExecutionPolicy,
    StartupSessionTracker, StartupSnippetContext, StartupStatus, SyncEntityType, SyncRecord,
};
use shellumi_storage::{
    CloudProviderRecord, DiscoveredHostRecord, HostStore, SavedHost, SavedIdentity, SavedSnippet,
    SavedTunnel, SavedWorkspace, SessionRecordingRecord,
};
use shellumi_terminal::{Color, SearchBuffer, SearchMatch, StyledSpan, Terminal, TerminalCommand};
use text_input::TextInput;
use theme::rgb;

mod app_appearance;
mod app_log_level;
mod terminal_fonts;
mod terminal_resources;
mod terminal_theme;

#[cfg(target_os = "macos")]
pub(crate) const MONOSPACE_FONT: &str = "Menlo";
#[cfg(target_os = "windows")]
pub(crate) const MONOSPACE_FONT: &str = "Consolas";
#[cfg(not(any(target_os = "macos", target_os = "windows")))]
pub(crate) const MONOSPACE_FONT: &str = "DejaVu Sans Mono";

actions!(
    shellumi,
    [
        RefreshHosts,
        ToggleCommandPalette,
        NewTab,
        OpenLocalTerminal,
        CloseTab,
        NextTab,
        PrevTab,
        SelectTab1,
        SelectTab2,
        SelectTab3,
        SelectTab4,
        SelectTab5,
        SelectTab6,
        SelectTab7,
        SelectTab8,
        SelectTab9,
        SplitVertical,
        SplitHorizontal,
        FocusNextPane,
        FocusPrevPane,
        ClosePane,
        ToggleFocusMode,
        ToggleBroadcast,
        ToggleSnippets,
        FindInTerminal,
        ZoomIn,
        ZoomOut,
        ResetZoom,
        QuickConnect,
        NewHost,
        ReconnectSession,
        ToggleSidebar,
        GoToHosts,
        GoToOverview,
        GoToWorkspaces,
        GoToSftp,
        GoToKeychain,
        GoToPortForwarding,
        OpenSettings,
        ToggleSidebarCollapse,
        Quit,
        AboutApp,
        OpenVaultsMenu,
        OpenSftpMenu,
        OpenSettingsMenu,
        HideApp,
        HideOthersApp,
        ShowAllApp,
        UndoAction,
        RedoAction,
        CutAction,
        CopyAction,
        PasteAction,
        SelectAllAction,
        MinimizeWindow,
        ZoomWindow,
        BringAllToFront,
        OpenShortcutsHelp,
        OpenVaultInNewWindow,
        RunSetupWizard,
    ]
);

#[derive(Clone, Debug, PartialEq)]
enum SftpPaneHost {
    Local,
    Remote(Box<SavedHost>),
}

#[derive(Clone, Debug, PartialEq)]
struct SftpContextMenuState {
    is_left: bool,
    entry_name: String,
    entry_path: String,
    is_dir: bool,
    target_idx: usize,
    cursor_x: f32,
    cursor_y: f32,
}

#[derive(Clone)]
enum SftpModalAction {
    Rename {
        entry_name: String,
        entry_path: String,
        input: Entity<TextInput>,
    },
    Delete {
        entry_name: String,
        entry_path: String,
        is_dir: bool,
    },
    NewFolder {
        input: Entity<TextInput>,
    },
    NewFile {
        input: Entity<TextInput>,
    },
    EditPermissions {
        entry_name: String,
        entry_path: String,
        input: Entity<TextInput>,
    },
    Properties {
        entry_name: String,
        entry_path: String,
        size: u64,
        permissions: String,
        sha256: Option<String>,
    },
    Conflict {
        job_id: shellumi_core::JobId,
        source_display: String,
        destination_display: String,
        apply_to_all: bool,
    },
}

#[derive(Clone)]
struct SftpModalState {
    is_left: bool,
    endpoint_generation: u64,
    target_dir: String,
    action: SftpModalAction,
    error: Option<String>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Default)]
enum SftpSortField {
    #[default]
    Name,
    Size,
    Modified,
    Kind,
}

#[derive(Debug)]
struct SftpPaneView {
    browse_control: Option<shellumi_core::TransferControl>,
    host: Option<SftpPaneHost>,
    endpoint_id: Option<shellumi_core::EndpointId>,
    is_selecting_host: bool,
    current_path: String,
    history_back: Vec<String>,
    history_forward: Vec<String>,
    entries: Vec<FileEntry>,
    selected_file: Option<String>,
    selected_files: std::collections::HashSet<String>,
    selection_anchor: Option<String>,
    filter: String,
    filter_active: bool,
    filter_input: Option<Entity<TextInput>>,
    address_editing: bool,
    address_input: Option<Entity<TextInput>>,
    host_search_input: Option<Entity<TextInput>>,
    show_hidden: bool,
    sort_field: SftpSortField,
    sort_ascending: bool,
    actions_open: bool,
    loading: bool,
    error: Option<String>,
    listing_generation: u64,
    capacity: Option<shellumi_core::DiskCapacity>,
}

impl Default for SftpPaneView {
    fn default() -> Self {
        Self {
            browse_control: None,
            host: None,
            endpoint_id: None,
            is_selecting_host: false,
            current_path: "/".to_string(),
            history_back: Vec::new(),
            history_forward: Vec::new(),
            entries: Vec::new(),
            selected_file: None,
            selected_files: std::collections::HashSet::new(),
            selection_anchor: None,
            filter: String::new(),
            filter_active: false,
            filter_input: None,
            address_editing: false,
            address_input: None,
            host_search_input: None,
            show_hidden: false,
            sort_field: SftpSortField::Name,
            sort_ascending: true,
            actions_open: false,
            loading: false,
            error: None,
            listing_generation: 0,
            capacity: None,
        }
    }
}

#[derive(Debug)]
enum RemoteFileOperation {
    Rename { source: String, destination: String },
    Delete { path: String, is_dir: bool },
    Mkdir { path: String },
    CreateFile { path: String },
    Permissions { path: String, mode: u32 },
}

pub(crate) fn connect_saved_sftp(
    database: Option<String>,
    active_vault_id: Option<&str>,
    active_vault_key: Option<&shellumi_core::VaultKey>,
    host_id: i64,
    destination: &SshDestination,
    options: &SftpConnectOptions,
) -> Result<SftpClient, SftpError> {
    let Some(database) = database else {
        return SftpClient::connect(destination, options);
    };
    let runtime = tokio::runtime::Builder::new_current_thread().build()?;
    let plan = runtime
        .block_on(shellumi_storage::desktop::resolve_connection_with_key(
            &database,
            host_id,
            active_vault_id,
            active_vault_key,
        ))
        .map_err(SftpError::ProcessSpawn)?;
    let target = plan.destination.clone();
    let resolved = saved_sftp_options(plan, options, || true)?;
    SftpClient::connect(&target, &resolved)
}

pub(crate) fn saved_sftp_options(
    plan: shellumi_core::connection::ConnectionPlan,
    options: &SftpConnectOptions,
    authorized: impl Fn() -> bool + Send + Sync + 'static,
) -> Result<SftpConnectOptions, SftpError> {
    let password = plan.uses_vault_password();
    let environment = if password {
        Vec::new()
    } else {
        askpass::environment(&plan).map_err(SftpError::ProcessSpawn)?
    };
    let mut base = SftpConnectOptions {
        port: Some(plan.destination.port().get()),
        identity_file: plan.identity_file.clone(),
        certificate_file: plan.certificate_file.clone(),
        extra_ssh_options: plan.authentication_options.clone(),
        environment,
        ..Default::default()
    };
    if let Some(jump) = plan.jump_host.clone() {
        base.extra_ssh_options.push(("ProxyJump".into(), jump));
    }
    if password {
        base.credential_provider = Some(shellumi_core::sftp::SftpCredentialProvider::new(
            move |destination| {
                if destination != &plan.destination || !authorized() {
                    return Err(SftpError::PermissionDenied(
                        "The saved SFTP vault scope changed.".into(),
                    ));
                }
                askpass::process_credentials(&plan)
                    .map(|values| values.into_sftp())
                    .map_err(SftpError::ProcessSpawn)
            },
        ));
    }
    Ok(shellumi_core::merge_connect_options(&base, options))
}

fn parse_sftp_permissions(input: &str) -> Option<u32> {
    let input = input.trim();
    if input.is_empty() || input.len() > 4 || !input.bytes().all(|b| (b'0'..=b'7').contains(&b)) {
        return None;
    }
    u32::from_str_radix(input, 8)
        .ok()
        .filter(|mode| *mode <= 0o7777)
}

#[derive(Clone, Debug)]
struct SftpDragPayload {
    from_left: bool,
    source_generation: u64,
    source_dir: String,
    files: Vec<String>,
}

struct DragPreviewView {
    label: String,
}

impl Render for DragPreviewView {
    fn render(&mut self, _: &mut Window, _: &mut Context<Self>) -> impl IntoElement {
        div()
            .px_3()
            .py_1p5()
            .rounded_md()
            .bg(rgb(MacTheme::SURFACE_ACTIVE))
            .border_1()
            .border_color(rgb(MacTheme::ACCENT_BLUE))
            .shadow_lg()
            .text_xs()
            .font_weight(FontWeight::MEDIUM)
            .text_color(rgb(MacTheme::TEXT_PRIMARY))
            .flex()
            .items_center()
            .gap_1p5()
            .child(crate::ui::icon::Icon::new(crate::ui::icon::IconName::Snippets).size(16.0))
            .child(self.label.clone())
    }
}

enum HostState {
    NoDatabase,
    Loading,
    Loaded(Vec<SavedHost>),
    MigrationRequired(String),
    Error(String),
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct ConflictModalState {
    vault_id: String,
    items: Vec<ConflictItemView>,
    selected_index: usize,
    resolutions: Vec<Option<ConflictResolutionChoice>>,
    #[allow(dead_code)]
    file_id: String,
}

impl ConflictModalState {
    fn unreviewed(&self) -> usize {
        self.items
            .len()
            .saturating_sub(self.resolutions.iter().flatten().count())
    }

    fn reviewed_resolutions(&self) -> Option<Vec<ConflictResolutionChoice>> {
        if self.items.is_empty() || self.items.len() != self.resolutions.len() {
            return None;
        }
        self.resolutions.iter().copied().collect()
    }
}

struct SnippetModalVariable {
    name: String,
    is_secret: bool,
    default_value: Option<String>,
    input: Entity<TextInput>,
}

struct SnippetModalState {
    #[allow(dead_code)]
    snippet_id: i64,
    snippet_name: String,
    command_template: String,
    execute: bool,
    variables: Vec<SnippetModalVariable>,
    error: Option<String>,
    target_pane_id: Option<u64>,
    target_session_generation: u64,
    target_vault_generation: u64,
    target_vault_id: String,
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct BatchHostItem {
    id: i64,
    name: String,
    destination: SshDestination,
    group: Option<String>,
    tags: Vec<String>,
    selected: bool,
    status: BatchHostStatus,
    exit_code: Option<i32>,
    output: String,
    duration_ms: Option<u64>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum BatchExecutionPolicyChoice {
    Sequential,
    Parallel,
}

struct BatchModalState {
    snippet_id: i64,
    snippet_name: String,
    command_template: String,
    policy: BatchExecutionPolicyChoice,
    concurrency: usize,
    variables: Vec<SnippetModalVariable>,
    hosts: Vec<BatchHostItem>,
    search_input: Entity<TextInput>,
    dry_run: bool,
    is_running: bool,
    summary: Option<BatchExecutionSummary>,
    error: Option<String>,
    expanded_host_output: Option<i64>,
}

struct CommandPaletteState {
    input: Entity<TextInput>,
    registry: PaletteRegistry,
    selected_idx: usize,
    return_focus: Option<gpui::FocusHandle>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum TeamModalTab {
    Vaults,
    Members,
    AuditLog,
}

struct TeamModalState {
    active_tab: TeamModalTab,
    vaults: Vec<SharedVault>,
    selected_vault_id: Option<String>,
    members: Vec<TeamMember>,
    audit_records: Vec<SharingAuditRecord>,
    new_vault_name: Entity<TextInput>,
    new_vault_desc: Entity<TextInput>,
    invite_user_id: Entity<TextInput>,
    invite_name: Entity<TextInput>,
    invite_public_key: Entity<TextInput>,
    invite_role: TeamRole,
    error: Option<String>,
    status_message: Option<String>,
    is_loading: bool,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum InfraModalTab {
    Managed,
    Providers,
    Ansible,
}

impl InfraModalTab {
    const ALL: [Self; 3] = [Self::Managed, Self::Providers, Self::Ansible];

    fn index(self) -> usize {
        match self {
            Self::Managed => 0,
            Self::Providers => 1,
            Self::Ansible => 2,
        }
    }

    fn navigation_target(self, key: &str) -> Option<Self> {
        let count = Self::ALL.len();
        let index = match key {
            "left" => (self.index() + count - 1) % count,
            "right" => (self.index() + 1) % count,
            "home" => 0,
            "end" => count - 1,
            _ => return None,
        };
        Some(Self::ALL[index])
    }
}

struct InfraModalState {
    #[cfg(feature = "monitoring-acceptance")]
    layout: gpui::ScrollHandle,
    #[cfg(feature = "monitoring-acceptance")]
    header_layout: [gpui::ScrollHandle; 2],
    managed: Option<ui::managed_discovery::DiscoveryPanel>,
    active_tab: InfraModalTab,
    tab_focus: [FocusHandle; 3],
    cloud_kind_focus: [FocusHandle; 4],
    providers_requested: bool,
    show_provider_form: bool,
    providers: Vec<CloudProviderRecord>,
    selected_provider_id: Option<String>,
    discovered: Vec<DiscoveredHostRecord>,
    new_provider_name: Entity<TextInput>,
    new_provider_kind: CloudProviderKind,
    new_provider_region: Entity<TextInput>,
    new_provider_path: Entity<TextInput>,
    #[allow(dead_code)]
    ansible_file_path: Entity<TextInput>,
    #[allow(dead_code)]
    ansible_is_yaml: bool,
    error: Option<String>,
    status_message: Option<String>,
    is_loading: bool,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum DiagnosticsModalTab {
    HealthChecks,
    Benchmarks,
}

struct DiagnosticsModalState {
    active_tab: DiagnosticsModalTab,
    report: Option<DiagnosticsReport>,
    benchmark_report: Option<BenchmarkReport>,
    is_running: bool,
    is_running_benchmarks: bool,
    error: Option<String>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum CreateVaultModalTab {
    RemoteServer,
    Local,
}

pub(crate) type MemberKeyChoices = (
    String,
    u64,
    Vec<shellumi_storage::server_sync::member_key_delivery::MemberKeyRecipient>,
);

pub(crate) struct CreateVaultModalState {
    pub(crate) active_tab: CreateVaultModalTab,
    pub(crate) new_shared_team_vault: bool,
    pub(crate) shared_team_invite_input: Entity<TextInput>,
    pub(crate) server_url_input: Entity<TextInput>,
    pub(crate) username_input: Entity<TextInput>,
    pub(crate) password_input: Entity<TextInput>,
    pub(crate) device_name_input: Entity<TextInput>,
    pub(crate) vault_name_input: Entity<TextInput>,
    pub(crate) vault_passphrase_input: Entity<TextInput>,
    pub(crate) local_vault_desc_input: Entity<TextInput>,
    pub(crate) local_vault_password_input: Entity<TextInput>,
    pub(crate) local_vault_password_confirm_input: Entity<TextInput>,
    pub(crate) remember_in_keychain: bool,
    pub(crate) generated_recovery_code: Option<String>,
    pub(crate) recovery_code_confirmed: bool,
    pub(crate) error: Option<String>,
    pub(crate) status_message: Option<String>,
    pub(crate) is_testing: bool,
    pub(crate) is_submitting: bool,
}

pub(crate) struct UnlockVaultModalState {
    pub(crate) vault_id: String,
    pub(crate) vault_name: String,
    pub(crate) passphrase_input: Entity<TextInput>,
    pub(crate) remember_in_keychain: bool,
    pub(crate) error: Option<String>,
    pub(crate) is_submitting: bool,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum AdditionalVaultsTab {
    CreateLocal,
    RestoreLocal,
    ConnectServer,
}

pub(crate) struct SetupWizardModalState {
    pub(crate) state: shellumi_core::setup::SetupState,
    pub(crate) installation_status: shellumi_core::setup::InstallationStatus,
    pub(crate) base_dir: std::path::PathBuf,
    // Step 2: Default Vault inputs
    pub(crate) default_password_input: Entity<TextInput>,
    pub(crate) default_password_confirm_input: Entity<TextInput>,
    pub(crate) default_recovery_code: Option<String>,
    pub(crate) recovery_code_confirmed: bool,
    pub(crate) remember_in_keychain: bool,
    pub(crate) legacy_password_input: Entity<TextInput>,
    pub(crate) existing_unlock_input: Entity<TextInput>,
    pub(crate) unlock_with_recovery_code: bool,
    pub(crate) restore_with_google_drive: bool,
    pub(crate) interrupted_recovery_code: bool,
    // Step 3: Google Drive inputs
    pub(crate) google_client_id_input: Entity<TextInput>,
    pub(crate) is_connecting_google: bool,
    pub(crate) google_auth_url: Option<String>,
    pub(crate) cloud_snapshots: Vec<shellumi_core::SyncVault>,
    pub(crate) cloud_vaults: Vec<shellumi_core::CloudVaultSummary>,
    pub(crate) cloud_vault_password_input: Entity<TextInput>,
    pub(crate) cloud_credential_backup_code: Entity<TextInput>,
    pub(crate) is_fetching_snapshots: bool,
    pub(crate) sync_default_opt_in: bool,
    // Step 4: Additional Vaults inputs
    pub(crate) additional_tab: AdditionalVaultsTab,
    pub(crate) sec_vault_name_input: Entity<TextInput>,
    pub(crate) sec_vault_password_input: Entity<TextInput>,
    pub(crate) sec_vault_password_confirm_input: Entity<TextInput>,
    pub(crate) sec_vault_keychain: bool,
    pub(crate) sec_vault_drive_opt_in: bool,
    pub(crate) sec_recovery_code: Option<String>,
    pub(crate) sec_recovery_confirmed: bool,
    // Step 4: Server inputs
    pub(crate) server_url_input: Entity<TextInput>,
    pub(crate) server_user_input: Entity<TextInput>,
    pub(crate) server_pass_input: Entity<TextInput>,
    pub(crate) server_device_name_input: Entity<TextInput>,
    pub(crate) is_testing_server: bool,
    // Step 5: Verification Report
    pub(crate) verification_report: Option<shellumi_core::setup::SetupVerificationReport>,
    // Common
    pub(crate) is_busy: bool,
    pub(crate) error: Option<String>,
    pub(crate) status_message: Option<String>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum MobileViewportPreset {
    IPhone15Pro,
    IPadPro11,
    AndroidPixel8,
}

impl MobileViewportPreset {
    fn label(&self) -> &'static str {
        match self {
            Self::IPhone15Pro => "iPhone 15 Pro (393 × 852)",
            Self::IPadPro11 => "iPad Pro 11\" (834 × 1194)",
            Self::AndroidPixel8 => "Google Pixel 8 (412 × 924)",
        }
    }

    fn terminal_cols_rows(&self) -> (u16, u16) {
        match self {
            Self::IPhone15Pro => (80, 24),
            Self::IPadPro11 => (120, 36),
            Self::AndroidPixel8 => (82, 26),
        }
    }
}

struct MobileSimulatorModalState {
    preset: MobileViewportPreset,
    accessory_bar: VirtualAccessoryBar,
    lifecycle_manager: MobileLifecycleManager,
    simulated_output: Vec<String>,
    input_history: Vec<String>,
}

const SHELL_INTEGRATION_SETTINGS: &str = "Shell Integration";

#[derive(Clone, Debug, PartialEq)]
struct ShellIntegrationSettingsState {
    source_pane: Option<(u64, u64, u64)>,
    selected_shell: String,
    show_hook_preview: bool,
    setup_command_copied: bool,
    test_prompt_input: String,
    detected_prompt_kind: Option<PasswordPromptKind>,
    test_query_input: String,
    autocomplete_results: Vec<CompletionItem>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum SessionReplayTab {
    RecordingsList,
    ReplayPlayer,
}

struct SessionReplayModalState {
    modal_instance_id: u64,
    active_tab: SessionReplayTab,
    recordings: Vec<SessionRecordingSummary>,
    selected_recording_id: Option<String>,
    current_recording: Option<SessionRecordingRecord>,
    playback_engine: Option<CastPlaybackEngine>,
    replay_terminal: Option<Terminal>,
    replay_generation: u64,
    screen_output_buffer: String,
    status_notification: Option<String>,
    list_loading: bool,
}

struct TunnelModalState {
    editing_id: Option<i64>,
    tunnels: Vec<SavedTunnel>,
    selected_index: usize,
    active_states: std::collections::HashMap<i64, ActiveTunnelState>,
    name_input: Entity<TextInput>,
    bind_port_input: Entity<TextInput>,
    target_host_input: Entity<TextInput>,
    target_port_input: Entity<TextInput>,
    forwarding_type: ForwardingType,
    selected_host_id: Option<i64>,
    auto_start: bool,
    error: Option<String>,
    status_message: Option<String>,
    is_loading: bool,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum HostViewMode {
    Grid,
    List,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum HostSortMode {
    AlphaAsc,
    AlphaDesc,
    Newest,
    Oldest,
}

#[allow(dead_code)]
struct GroupInspectorState {
    original_name: String,
    name: Entity<TextInput>,
    parent_group: Entity<TextInput>,
    default_username: Entity<TextInput>,
    default_port: Entity<TextInput>,
    identity_id: Option<i64>,
    windows_identity_id: Option<i64>,
    group_picker: Option<&'static str>,
    advanced_defaults_open: bool,
    inline_identity: Option<(bool, IdentityModalState)>,
    inline_base_dirty: bool,
    cloud_sync: bool,
    error: Option<String>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum InspectorIdentityMethod {
    Password,
    Key,
    Agent,
}

struct IdentityDraftBaseline {
    method: Option<InspectorIdentityMethod>,
    name: String,
    username: String,
    key_path: String,
    tags: String,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
enum IdentityKeyStorage {
    #[default]
    File,
    Vault,
}

struct IdentityModalState {
    key_storage: IdentityKeyStorage,
    move_key: bool,
    method: Option<InspectorIdentityMethod>,
    editing_id: Option<i64>,
    baseline: IdentityDraftBaseline,
    name: Entity<TextInput>,
    username: Entity<TextInput>,
    key_path: Entity<TextInput>,
    password: Entity<TextInput>,
    passphrase: Entity<TextInput>,
    tags: Entity<TextInput>,
    error: Option<String>,
}

struct InviteTeamModalState {
    emails: Vec<Entity<TextInput>>,
    #[allow(dead_code)]
    status_message: Option<String>,
}

#[allow(dead_code)]
pub(crate) struct SnippetFormState {
    pub(crate) id: Option<i64>,
    pub(crate) name: Entity<TextInput>,
    pub(crate) description: Entity<TextInput>,
    pub(crate) command: Entity<TextInput>,
    pub(crate) tags: Entity<TextInput>,
    pub(crate) package: Entity<TextInput>,
    pub(crate) package_picker_open: bool,
    pub(crate) package_highlight: Option<usize>,
    pub(crate) package_search: Entity<TextInput>,
    pub(crate) package_trigger_focus: gpui::FocusHandle,
    pub(crate) package_picker_subscriptions: Option<(gpui::Subscription, gpui::Subscription)>,
    pub(crate) error: Option<String>,
    pub(crate) saving: bool,
}

#[allow(dead_code)]
pub(crate) struct TunnelFormState {
    pub(crate) host_picker_open: bool,
    pub(crate) host_search: Entity<TextInput>,
    pub(crate) id: Option<i64>,
    pub(crate) name: Entity<TextInput>,
    pub(crate) forwarding_type: ForwardingType,
    pub(crate) bind_port: Entity<TextInput>,
    pub(crate) target_host: Entity<TextInput>,
    pub(crate) target_port: Entity<TextInput>,
    pub(crate) host_id: Option<i64>,
    pub(crate) auto_start: bool,
    pub(crate) error: Option<String>,
    pub(crate) saving: bool,
}

#[allow(dead_code)]
pub(crate) struct WorkspaceFormState {
    pub(crate) host_picker_open: bool,
    pub(crate) host_search: Entity<TextInput>,
    pub(crate) id: Option<i64>,
    pub(crate) sessions: Vec<WorkspaceSession>,
    pub(crate) original: Option<SavedWorkspace>,
    pub(crate) capture_from_terminal: bool,
    pub(crate) name: Entity<TextInput>,
    pub(crate) layout: String,
    pub(crate) description: Entity<TextInput>,
    pub(crate) error: Option<String>,
    pub(crate) saving: bool,
}

#[allow(dead_code)]
pub(crate) struct VaultFormState {
    pub(crate) change_passphrase_open: bool,
    pub(crate) vault_id: Option<String>,
    pub(crate) name: Entity<TextInput>,
    pub(crate) is_remote: bool,
    pub(crate) server_url: Entity<TextInput>,
    pub(crate) current_passphrase: Entity<TextInput>,
    pub(crate) passphrase: Entity<TextInput>,
    pub(crate) confirm_passphrase: Entity<TextInput>,
    pub(crate) generated_recovery_code: Option<String>,
    pub(crate) recovery_code_confirmed: bool,
    pub(crate) error: Option<String>,
    pub(crate) saving: bool,
}

#[allow(dead_code)]
pub(crate) struct ProviderFormState {
    pub(crate) id: Option<String>,
    pub(crate) name: Entity<TextInput>,
    pub(crate) provider_type: String,
    pub(crate) api_key: Entity<TextInput>,
    pub(crate) secret_key: Entity<TextInput>,
    pub(crate) region: Entity<TextInput>,
    pub(crate) error: Option<String>,
    pub(crate) saving: bool,
}

#[allow(dead_code)]
pub(crate) struct TeamFormState {
    pub(crate) member_id: Option<String>,
    pub(crate) email: Entity<TextInput>,
    pub(crate) role: String,
    pub(crate) public_key: Entity<TextInput>,
    pub(crate) error: Option<String>,
    pub(crate) sending: bool,
}

#[derive(Clone, Debug, PartialEq)]
pub(crate) enum DeleteTarget {
    Host(i64, String),
    Group(String),
    Identity(i64, String),
    Snippet(i64, String),
    LegacySnippets {
        vault_id: String,
        generation: u64,
        reviewed: Vec<i64>,
    },
    Tunnel(i64, String),
    Workspace(i64, String),
    Vault(String, String),
    Provider(String, String),
    TeamMember(String, String),
}

struct Shellumi {
    sftp_jobs: std::collections::HashMap<(u64, u64), sftp_transfer::TransferJob>,
    connection_ops: ConnectionOpRegistry,
    rd_credential_edit_gen: std::collections::HashMap<u64, u64>,
    shared_rdp_selections: std::collections::HashMap<
        u64,
        shellumi_storage::server_sync::fenced_inventory::SharedDesktopSelection,
    >,
    shared_rdp_cancel: std::collections::HashMap<u64, tokio::sync::watch::Sender<bool>>,
    desktop: desktop::DesktopUi,
    pub(crate) terminal_resources: terminal_resources::TerminalResources,
    pub(crate) host_reachability: host_reachability::HostReachability,
    database: Option<String>,
    hosts: HostState,
    selected_host_id: Option<i64>,
    selected_group: Option<String>,
    page: Option<&'static str>,
    startup_view_resolved: bool,
    focus: FocusHandle,
    form: Option<HostForm>,
    form_error: Option<String>,
    saving: bool,
    tabs: Vec<SessionTab>,
    active_tab_idx: Option<usize>,
    next_tab_id: u64,
    search_input: Entity<TextInput>,
    quick_connect_input: Entity<TextInput>,
    quick_connect_error: Option<String>,
    quick_connect_popover_open: bool,
    quick_connect_popover_focus: gpui::FocusHandle,
    snippets: Vec<SavedSnippet>,
    snippet_package_specs: Vec<shellumi_core::snippet::SnippetPackageRecord>,
    terminal_tools_tab: Option<u64>,
    terminal_tool: ui::terminal_tools::TerminalTool,
    pub(crate) workspaces: Vec<SavedWorkspace>,
    pub(crate) identities: Vec<SavedIdentity>,
    pub(crate) tunnels: Vec<SavedTunnel>,
    tunnel_runtime: shellumi_core::tunnel_runtime::TunnelRuntime,
    tunnel_log: Option<(String, i64)>,
    pending_tunnel_delete: std::collections::HashSet<(String, i64)>,
    pub(crate) cloud_providers: Vec<shellumi_storage::CloudProviderRecord>,
    pub(crate) team_members: Vec<shellumi_core::TeamMember>,
    pub(crate) enrolled_devices: Vec<shellumi_core::EnrolledDevice>,
    pub(crate) has_pending_device_replacements: bool,
    pub(crate) incomplete_enrollments: Vec<shellumi_storage::EnrollmentOperationRecord>,
    pub(crate) team_invite_token_input: Option<Entity<TextInput>>,
    pub(crate) team_enrollment_busy: bool,
    pub(crate) team_enrollment_error: Option<String>,
    pub(crate) member_key_choices: Option<MemberKeyChoices>,
    pub(crate) pending_device_revoke: Option<(String, String, String)>,
    pub(crate) pending_device_replace: Option<(String, String, String)>,
    pub(crate) invite_scope: Option<InviteScope>,
    pub(crate) pending_invitation_inspector: Option<u64>,
    pub(crate) invitation_generation: std::sync::Arc<std::sync::atomic::AtomicU64>,
    pub(crate) last_created_invite: Option<CreatedInvite>,
    broadcast_manager: BroadcastManager,
    broadcast_warning: Option<String>,
    sync_status: AppSyncStatus,
    drive_sync_in_progress: bool,
    drive_auto: actions::drive_auto::DriveAutoState,
    drive_consent: Option<(String, bool)>,
    conflict_modal: Option<ConflictModalState>,
    snippet_modal: Option<SnippetModalState>,
    snippet_targets: snippet_targets::SnippetTargetState,
    batch_modal: Option<BatchModalState>,
    command_palette: Option<CommandPaletteState>,
    sync_scheduler: shellumi_core::SyncScheduler,
    team_modal: Option<TeamModalState>,
    infra_modal: Option<InfraModalState>,
    diagnostics_modal: Option<DiagnosticsModalState>,
    mobile_modal: Option<MobileSimulatorModalState>,
    shell_integration_settings: ShellIntegrationSettingsState,
    session_replay_modal: Option<SessionReplayModalState>,
    tunnel_modal: Option<TunnelModalState>,
    create_vault_modal: Option<CreateVaultModalState>,
    unlock_vault_modal: Option<UnlockVaultModalState>,
    pub(crate) setup_wizard_modal: Option<SetupWizardModalState>,
    #[cfg(any(target_os = "linux", target_os = "windows"))]
    chrome_drag_start: Option<gpui::Point<gpui::Pixels>>,
    sidebar_collapsed: bool,
    sidebar_toggle_focus: gpui::FocusHandle,
    sidebar_save_pending: bool,
    vault_dropdown_open: bool,
    active_vault: String,
    active_vault_id: String,
    pub(crate) active_vault_keys: std::collections::HashMap<String, shellumi_core::VaultKey>,
    pub(crate) shared_editor: actions::shared_editor::SharedEditorState,
    pub(crate) is_server_sync_in_progress: bool,
    pub(crate) shared_desktop_projection: Option<(
        String,
        Vec<shellumi_storage::server_sync::fenced_inventory::SharedDesktopSelection>,
    )>,
    server_ws_status: Option<shellumi_core::server::WsConnectionStatus>,
    active_ws_client: Option<shellumi_core::server::ShellumiWsClient>,
    available_vaults: Vec<actions::VaultContextSummary>,
    sftp_left_pane: SftpPaneView,
    sftp_right_pane: SftpPaneView,
    sftp_controller: sftp_controller::SftpController,
    retired_sftp_browsers:
        std::collections::HashMap<shellumi_core::EndpointId, shellumi_core::TransferControl>,
    sftp_transfer_drawer_open: bool,
    sftp_split_ratio: f32,
    sftp_narrow_active_left: bool,
    sftp_editors: Vec<sftp_editor::SftpEditorTabState>,
    active_sftp_editor_idx: Option<usize>,
    view_mode: HostViewMode,
    view_mode_menu_open: bool,
    sort_mode: HostSortMode,
    sort_menu_open: bool,
    tag_filter_popover_open: bool,
    active_tag_filter: Option<String>,
    profile_menu_open: bool,
    invite_modal: Option<InviteTeamModalState>,
    group_inspector: Option<GroupInspectorState>,
    identity_modal: Option<IdentityModalState>,
    sftp_context_menu: Option<SftpContextMenuState>,
    sftp_modal: Option<SftpModalState>,
    pub(crate) delete_confirm: Option<DeleteTarget>,
    #[allow(dead_code)]
    pub(crate) inspector_coordinator: ui::inspector::InspectorCoordinator,
    pub(crate) current_inspector_width: Option<f32>,
    pub(crate) measured_workspace_width: Option<f32>,
    pub(crate) layout_epoch: u64,
    pub(crate) last_window_geometry: Option<(f32, f32, f32)>,
    #[cfg(feature = "monitoring-acceptance")]
    terminal_viewport_observer: TerminalViewportObserver,
    pub(crate) last_inspector_layout_sig:
        Option<(bool, crate::ui::layout::InspectorPresentation, u32)>,
    pub(crate) vault_load_generation: u64,
    pub(crate) tab_overflow_menu_open: bool,
    pub(crate) tab_overflow_x: f32,
    pub(crate) failed_recordings: Vec<FailedRecoverableRecording>,
    pub(crate) bell_audio: bell_audio::BellAudioService,
    pub(crate) next_replay_modal_id: u64,
    pub(crate) replay_list_request_id: u64,
    replay_timeline_focus: gpui::FocusHandle,
    replay_screen_scroll: gpui::ScrollHandle,
    pub(crate) side_panel_focus: FocusHandle,
    pub(crate) snippet_form: Option<SnippetFormState>,
    pub(crate) tunnel_form: Option<TunnelFormState>,
    pub(crate) workspace_form: Option<WorkspaceFormState>,
    pub(crate) vault_form: Option<VaultFormState>,
    pub(crate) provider_form: Option<ProviderFormState>,
    pub(crate) team_form: Option<TeamFormState>,
    pub(crate) pending_window_action: Option<PendingWindowAction>,
    pending_terminal_split: Option<TerminalSplitRequest>,
    terminal_split_search: Entity<TextInput>,
    pub(crate) approved_close_once: bool,
    rd_canvas_submitted: std::collections::HashMap<u64, (u64, u64)>,
    pub(crate) rd_canvas_measurements: std::collections::HashMap<u64, CanvasMeasurement>,
    pub(crate) rd_pan_state: std::collections::HashMap<u64, shellumi_remote_desktop::PanState>,
    pub(crate) rd_resize_state: std::collections::HashMap<u64, RdAutoResizeState>,
    pub(crate) rd_input_controllers:
        std::collections::HashMap<u64, shellumi_remote_desktop::RemoteInputController>,
    pub(crate) rd_focus_handles: std::collections::HashMap<u64, FocusHandle>,
    pub(crate) rd_view_only_transition_seq: u64,
    pub(crate) rd_keyboard_mapping: shellumi_remote_desktop::KeyboardMappingMode,
    pub(crate) rd_transfers: std::collections::HashMap<u64, Vec<RdTransferJob>>,
    pub(crate) clipboard_window_id: gpui::WindowId,
    pub(crate) rd_clipboard_brokers:
        std::collections::HashMap<u64, crate::native_clipboard::NativeClipboardBroker>,
    rd_auto_file_clipboards: std::collections::HashMap<u64, AutomaticRdpFileClipboard>,
    rd_file_clipboard_watch: Option<gpui::Task<()>>,
    pub(crate) vault_trigger_bounds: Option<gpui::Bounds<gpui::Pixels>>,
    pub(crate) tab_overflow_trigger_bounds: Option<gpui::Bounds<gpui::Pixels>>,
    pub(crate) pending_rotation_recoveries: Vec<vault_rotation::PendingRotationRecovery>,
    pub(crate) startup_ready_tx: Option<async_channel::Sender<Result<(), String>>>,
}

#[derive(Default)]
struct AutomaticRdpFileClipboard {
    baseline: isize,
    ready_epoch: Option<u64>,
    offer: Option<AutomaticRdpFileOffer>,
}

#[derive(Clone, Copy)]
struct AutomaticRdpFileOffer {
    identity: shellumi_remote_desktop::SessionIdentity,
    sequence: isize,
    acknowledged: bool,
    paste_requested: bool,
    started: std::time::Instant,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum ConnectionOperationState {
    Pending,
    Consumed,
    Canceled,
    Superseded,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct ConnectionOperationError(pub &'static str);

impl std::fmt::Display for ConnectionOperationError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.0)
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct ConnectionOperationContext {
    pub window_id: gpui::WindowId,
    pub vault_id: String,
    pub vault_load_generation: u64,
    pub host_id: i64,
    pub host_revision: u64,
    pub operation_id: u64,
    pub tunnel_id: Option<i64>,
    pub tab_id: Option<u64>,
    pub connection_generation: Option<u64>,
    pub credential_edit_generation: u64,
}

#[derive(Clone, Debug)]
pub(crate) struct ConnectionOperationRecord {
    pub ctx: ConnectionOperationContext,
    pub state: ConnectionOperationState,
}

#[derive(Clone, Debug, Default)]
pub(crate) struct ConnectionOpRegistry {
    pub ops: std::collections::HashMap<u64, ConnectionOperationRecord>,
    pub next_op_id: u64,
    pub host_revisions: std::collections::HashMap<i64, u64>,
    pub(crate) ssh_password_handoffs: Vec<(
        ConnectionOperationContext,
        shellumi_core::ssh_password_handoff::SshPasswordHandoffRevoker,
    )>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub(crate) struct RemoteSessionKey {
    pub tab_id: u64,
    pub connection_generation: u64,
}

#[derive(Clone, Copy, Debug, PartialEq)]
pub(crate) struct CanvasMeasurement {
    pub tab_id: u64,
    pub layout_epoch: u64,
    pub viewport: gpui::Bounds<gpui::Pixels>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum ResizeOrigin {
    Automatic,
    Manual,
    Preset,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct PendingResizeRequest {
    pub request_id: u64,
    pub connection_generation: u64,
    pub layout_generation: u64,
    pub auto_cancel_generation: u64,
    pub dimensions: (u32, u32),
    pub origin: ResizeOrigin,
    pub retry_count: u8,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum ResizeRequestOutcome {
    Skipped,
    Debounced {
        debounce_gen: u64,
        auto_cancel_gen: u64,
    },
    DispatchNow,
    QueuedBehindInFlight,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(crate) struct RdAutoResizeState {
    pub layout_generation: u64,
    pub connection_generation: u64,
    pub auto_cancel_generation: u64,
    pub debounce_generation: u64,
    pub desired: Option<PendingResizeRequest>,
    pub in_flight: Option<PendingResizeRequest>,
    pub next_request_id: u64,
    pub last_confirmed: Option<(u32, u32)>,
    pub last_rejected: Option<(u32, u32)>,
    pub last_error: Option<String>,
    pub pending_manual_recalc: bool,
    pub settling_after_timeout: bool,
}

impl RdAutoResizeState {
    pub fn reset_for_connection(&mut self, connection_generation: u64) {
        self.connection_generation = connection_generation;
        self.desired = None;
        self.in_flight = None;
        self.last_confirmed = None;
        self.last_rejected = None;
        self.debounce_generation = self.debounce_generation.wrapping_add(1);
        self.auto_cancel_generation = self.auto_cancel_generation.wrapping_add(1);
        self.last_error = None;
        self.pending_manual_recalc = false;
        self.settling_after_timeout = false;
    }

    /// Invalidate geometry-dependent pending state when `layout_epoch` advances.
    /// Already in-flight protocol negotiations settle safely, while obsolete queued
    /// requests and debounce timers are discarded. Manual Match Viewport intent is
    /// flagged for recalculation once fresh geometry arrives.
    pub fn invalidate_layout(&mut self, new_layout_epoch: u64) {
        self.layout_generation = new_layout_epoch;
        self.debounce_generation = self.debounce_generation.wrapping_add(1);
        if let Some(req) = self.desired {
            if req.origin != ResizeOrigin::Preset && req.layout_generation != new_layout_epoch {
                if req.origin == ResizeOrigin::Manual {
                    self.pending_manual_recalc = true;
                }
                self.desired = None;
            }
        }
    }

    /// Cancel all pending/debounced automatic resize work without disturbing
    /// an explicit manual request or the last confirmed resolution.
    pub fn cancel_automatic(&mut self) {
        self.auto_cancel_generation = self.auto_cancel_generation.wrapping_add(1);
        self.debounce_generation = self.debounce_generation.wrapping_add(1);
        if matches!(
            self.desired,
            Some(PendingResizeRequest {
                origin: ResizeOrigin::Automatic,
                ..
            })
        ) {
            self.desired = None;
        }
    }

    pub fn request_resize(
        &mut self,
        dimensions: (u32, u32),
        layout_generation: u64,
        origin: ResizeOrigin,
    ) -> ResizeRequestOutcome {
        if self.settling_after_timeout {
            return ResizeRequestOutcome::Skipped;
        }
        if origin == ResizeOrigin::Automatic {
            // Explicit manual requests take precedence over automatic resizes.
            if matches!(
                self.desired,
                Some(PendingResizeRequest {
                    origin: ResizeOrigin::Manual | ResizeOrigin::Preset,
                    ..
                })
            ) || self.pending_manual_recalc
            {
                return ResizeRequestOutcome::Skipped;
            }
            let same_desired = self.desired.map(|d| d.dimensions) == Some(dimensions);
            let same_in_flight = self.in_flight.map(|f| f.dimensions) == Some(dimensions);
            let already_confirmed =
                self.in_flight.is_none() && self.last_confirmed == Some(dimensions);
            if (same_desired && (same_in_flight || already_confirmed))
                || (self.desired.is_none() && (same_in_flight || already_confirmed))
            {
                return ResizeRequestOutcome::Skipped;
            }
            self.layout_generation = layout_generation;
            self.desired = Some(PendingResizeRequest {
                request_id: 0,
                connection_generation: self.connection_generation,
                layout_generation,
                auto_cancel_generation: self.auto_cancel_generation,
                dimensions,
                origin,
                retry_count: 0,
            });
            self.debounce_generation = self.debounce_generation.wrapping_add(1);
            ResizeRequestOutcome::Debounced {
                debounce_gen: self.debounce_generation,
                auto_cancel_gen: self.auto_cancel_generation,
            }
        } else {
            self.layout_generation = layout_generation;
            self.pending_manual_recalc = false;
            self.desired = Some(PendingResizeRequest {
                request_id: 0,
                connection_generation: self.connection_generation,
                layout_generation,
                auto_cancel_generation: self.auto_cancel_generation,
                dimensions,
                origin,
                retry_count: 0,
            });
            self.debounce_generation = self.debounce_generation.wrapping_add(1);
            if self.in_flight.is_some() {
                ResizeRequestOutcome::QueuedBehindInFlight
            } else {
                ResizeRequestOutcome::DispatchNow
            }
        }
    }

    /// Promote the next eligible `desired` request into `in_flight`, enforcing
    /// at most one outstanding resize negotiation, current `layout_epoch`, and
    /// matching `auto_cancel_generation`.
    pub fn take_ready_to_dispatch(
        &mut self,
        current_layout_epoch: u64,
        dynamic_resize_enabled: bool,
    ) -> Option<PendingResizeRequest> {
        if self.in_flight.is_some() || self.settling_after_timeout {
            return None;
        }
        let mut req = self.desired.take()?;
        if req.origin != ResizeOrigin::Preset && req.layout_generation != current_layout_epoch {
            if req.origin == ResizeOrigin::Manual {
                self.pending_manual_recalc = true;
            }
            return None;
        }
        if req.origin == ResizeOrigin::Automatic
            && (!dynamic_resize_enabled
                || req.auto_cancel_generation != self.auto_cancel_generation
                || self.last_confirmed == Some(req.dimensions))
        {
            return None;
        }
        self.next_request_id = self.next_request_id.wrapping_add(1);
        req.request_id = self.next_request_id;
        req.connection_generation = self.connection_generation;
        self.in_flight = Some(req);
        Some(req)
    }

    pub fn fail_dispatch(&mut self, request_id: u64, err: String) {
        if self.in_flight.map(|r| r.request_id) == Some(request_id) {
            self.in_flight = None;
            self.last_error = Some(err);
        }
    }

    pub fn handle_resize_failed(
        &mut self,
        size: (u32, u32),
        reason: String,
        current_layout_epoch: u64,
        dynamic_resize_enabled: bool,
    ) -> Option<PendingResizeRequest> {
        self.last_rejected = Some(size);
        self.last_error = Some(reason);
        if self.in_flight.map(|r| r.dimensions) == Some(size) {
            self.in_flight = None;
        }
        if self.in_flight.is_none() {
            return self.take_ready_to_dispatch(current_layout_epoch, dynamic_resize_enabled);
        }
        None
    }

    pub fn timeout_request(
        &mut self,
        request_id: u64,
        _current_layout_epoch: u64,
        _dynamic_resize_enabled: bool,
    ) -> Option<PendingResizeRequest> {
        let in_flight = self.in_flight?;
        if in_flight.request_id != request_id {
            return None;
        }
        // A timeout does not cancel a server-side activation sequence. Drop
        // queued work and quarantine further requests until the requested size
        // is confirmed or the transport is reset.
        self.in_flight = None;
        self.desired = None;
        self.pending_manual_recalc = false;
        self.settling_after_timeout = true;
        self.last_rejected = Some(in_flight.dimensions);
        self.last_error = Some("Display resize acknowledgement timed out".into());
        None
    }

    pub fn acknowledge(
        &mut self,
        size: (u32, u32),
        current_layout_epoch: u64,
        dynamic_resize_enabled: bool,
    ) -> Option<PendingResizeRequest> {
        self.last_confirmed = Some(size);
        if self.settling_after_timeout {
            if self.last_rejected != Some(size) {
                return None;
            }
            self.settling_after_timeout = false;
            self.last_rejected = None;
            self.last_error = None;
        }
        if self.in_flight.map(|r| r.dimensions) == Some(size) {
            self.in_flight = None;
            self.last_error = None;
        }
        if self.in_flight.is_none() {
            return self.take_ready_to_dispatch(current_layout_epoch, dynamic_resize_enabled);
        }
        None
    }
}

#[allow(dead_code)] // Retained status variants for the unfinished sync integration.
#[derive(Clone, Debug, PartialEq, Eq)]
enum AppSyncStatus {
    LocalOnly,
    UpToDate { last_sync_time: u64 },
    Syncing,
    Conflict { message: String },
    Error(String),
}

#[cfg(test)]
impl AppSyncStatus {
    fn label(&self) -> String {
        match self {
            Self::LocalOnly => "☁ Sync: Local only".to_string(),
            Self::UpToDate { .. } => "☁ Sync: Up to date".to_string(),
            Self::Syncing => "☁ Syncing…".to_string(),
            Self::Conflict { message } => format!("⚠ Sync conflict: {message}"),
            Self::Error(e) => format!("⚠ Sync error: {e}"),
        }
    }

    fn badge_color(&self) -> (u8, u8, u8) {
        match self {
            Self::LocalOnly => (0x37, 0x41, 0x51),
            Self::UpToDate { .. } => (0x06, 0x5f, 0x46),
            Self::Syncing => (0x1e, 0x40, 0xaf),
            Self::Conflict { .. } => (0x92, 0x40, 0x0e),
            Self::Error(_) => (0x99, 0x1b, 0x1b),
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum SessionKind {
    Ssh,
    Mosh,
    Telnet,
    Serial,
    Local,
    Sftp,
    RemoteDesktop,
    WinRm,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum RemoteDesktopProtocol {
    Vnc,
    Rdp,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[allow(dead_code)]
enum RemoteDesktopStatus {
    NotConnected,
    Connecting,
    Connected,
    Reconnecting { attempt: u32, max_attempts: u32 },
    Disconnected,
    Error,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum RemoteDesktopScaleMode {
    Fit,
    Original,
    Fill,
}

#[derive(Clone, Debug)]
#[allow(dead_code)]
struct RemoteDesktopState {
    host_name: String,
    target: String,
    protocol: RemoteDesktopProtocol,
    status: RemoteDesktopStatus,
    status_message: Option<String>,
    width: u32,
    height: u32,
    view_only: bool,
    scale_mode: RemoteDesktopScaleMode,
    color_depth: u8,
    fps: Option<u32>,
    latency_ms: Option<u32>,
    clipboard_text: Option<String>,
    clipboard_enabled: bool,
    error: Option<String>,
    last_action_note: Option<String>,
    framebuffer: Option<shellumi_remote_desktop::FramebufferSnapshot>,
    render_image: Option<std::sync::Arc<gpui::RenderImage>>,
    ui_handle: Option<shellumi_remote_desktop::SessionUiHandle>,
    metrics: shellumi_remote_desktop::SessionMetrics,
    username: Option<String>,
    password: Option<String>,
    domain: Option<String>,
    tls_strict: bool,
    tools_tab: Option<ui::remote_desktop_session::RemoteDesktopTool>,
    username_input: Option<Entity<TextInput>>,
    domain_input: Option<Entity<TextInput>>,
    password_input: Option<Entity<TextInput>>,
    enable_audio: bool,
    audio_muted: bool,
    audio_volume: u16,
    audio_active: bool,
    audio_format: Option<String>,
    audio_sample_rate: u32,
    audio_channels: u16,
    audio_bytes_received: u64,
    enable_microphone: bool,
    mic_muted: bool,
    mic_volume: u16,
    mic_active: bool,
    mic_format: Option<String>,
    mic_sample_rate: u32,
    mic_channels: u16,
    mic_bytes_sent: u64,
    mic_packets_sent: u64,
    display_control_ready: bool,
    max_monitor_area: Option<u64>,
    connection_generation: u64,
    dynamic_resize_enabled: bool,
    shared_folder: Option<std::path::PathBuf>,
    drive_name: Option<String>,
    drive_mounted: bool,
    drive_bytes_read: u64,
    drive_bytes_written: u64,
    drive_operations_count: u64,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum RdTransferPhase {
    Transferring,
    Completed,
    Failed,
    Cancelled,
}

#[derive(Clone, Debug)]
pub(crate) struct RdTransferJob {
    pub(crate) transfer_id: u64,
    pub(crate) direction: shellumi_remote_desktop::TransferDirection,
    pub(crate) phase: RdTransferPhase,
    pub(crate) file_count: usize,
    pub(crate) files: Vec<String>,
    pub(crate) target_dir: Option<String>,
    pub(crate) bytes_transferred: u64,
    pub(crate) total_bytes: u64,
    pub(crate) error: Option<String>,
}

impl Drop for RemoteDesktopState {
    fn drop(&mut self) {
        if let Some(pwd) = &mut self.password {
            use zeroize::Zeroize;
            pwd.zeroize();
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum SplitDirection {
    Grid,
    Horizontal,
    Vertical,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct TerminalSplitRequest {
    tab_id: u64,
    pane_id: u64,
    direction: SplitDirection,
    vault_id: String,
    vault_generation: u64,
}

#[derive(Clone, Debug, PartialEq)]
pub(crate) enum SplitNode {
    Leaf(u64),
    Split {
        direction: SplitDirection,
        ratio: f32,
        first: Box<SplitNode>,
        second: Box<SplitNode>,
    },
}

impl SplitNode {
    pub(crate) fn from_panes(pane_ids: &[u64], direction: Option<SplitDirection>) -> Option<Self> {
        if direction == Some(SplitDirection::Grid) {
            // Match the two-column preset with real split nodes so each
            // divider can be resized and later captured as a custom tree.
            let side_by_side = |row: &[u64]| Self::from_panes(row, Some(SplitDirection::Vertical));
            let mut rows = pane_ids.chunks(2).rev().filter_map(side_by_side);
            let mut root = rows.next()?;
            for (rows_below, row) in rows.enumerate() {
                root = Self::Split {
                    direction: SplitDirection::Horizontal,
                    ratio: 1. / (rows_below + 2) as f32,
                    first: Box::new(row),
                    second: Box::new(root),
                };
            }
            return Some(root);
        }
        let (&first_id, rest) = pane_ids.split_first()?;
        let mut root = Self::Leaf(first_id);
        let dir = direction.unwrap_or(SplitDirection::Vertical);
        for (idx, &pane_id) in rest.iter().enumerate() {
            let target = *pane_ids.get(idx).unwrap_or(&first_id);
            root.split_leaf(target, pane_id, dir);
        }
        Some(root)
    }

    pub(crate) fn split_leaf(
        &mut self,
        target_pane_id: u64,
        new_pane_id: u64,
        direction: SplitDirection,
    ) -> bool {
        match self {
            Self::Leaf(id) if *id == target_pane_id => {
                let old = *id;
                let dir = if direction == SplitDirection::Grid {
                    SplitDirection::Vertical
                } else {
                    direction
                };
                *self = Self::Split {
                    direction: dir,
                    ratio: 0.5,
                    first: Box::new(Self::Leaf(old)),
                    second: Box::new(Self::Leaf(new_pane_id)),
                };
                true
            }
            Self::Leaf(_) => false,
            Self::Split { first, second, .. } => {
                first.split_leaf(target_pane_id, new_pane_id, direction)
                    || second.split_leaf(target_pane_id, new_pane_id, direction)
            }
        }
    }

    pub(crate) fn remove_leaf(self, target_pane_id: u64) -> Option<Self> {
        match self {
            Self::Leaf(id) => (id != target_pane_id).then_some(Self::Leaf(id)),
            Self::Split {
                direction,
                ratio,
                first,
                second,
            } => {
                let first_res = first.remove_leaf(target_pane_id);
                let second_res = second.remove_leaf(target_pane_id);
                match (first_res, second_res) {
                    (Some(f), Some(s)) => Some(Self::Split {
                        direction,
                        ratio,
                        first: Box::new(f),
                        second: Box::new(s),
                    }),
                    (Some(surviving), None) | (None, Some(surviving)) => Some(surviving),
                    (None, None) => None,
                }
            }
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
#[allow(dead_code)]
pub(crate) enum PendingWindowAction {
    CloseTab(u64),
    CloseWindow,
    QuitApp,
}

#[derive(Clone, Debug, PartialEq)]
struct FailedRecoverableRecording {
    record: SessionRecordingRecord,
    vault_id: String,
    error: String,
}

#[derive(Clone, Copy, Debug, PartialEq)]
pub struct TerminalViewportGeometry {
    pub origin_x: f32,
    pub origin_y: f32,
    pub width: f32,
    pub height: f32,
    pub padding: f32,
    pub cell_width: f32,
    pub line_height: f32,
    pub rows: usize,
    pub cols: usize,
}

impl TerminalViewportGeometry {
    /// Converts window-space logical coordinates to 1-based live grid `(row, col)` if inside content area.
    pub fn hit_test_live(&self, win_x: f32, win_y: f32) -> Option<(usize, usize)> {
        let local_x = win_x - self.origin_x - self.padding;
        let local_y = win_y - self.origin_y - self.padding;
        let content_w = (self.width - self.padding * 2.0).max(0.0);
        let content_h = (self.height - self.padding * 2.0).max(0.0);
        if local_x < 0.0 || local_y < 0.0 || local_x > content_w || local_y > content_h {
            return None;
        }
        let col = ((local_x / self.cell_width.max(1.0)).floor() as usize)
            .min(self.cols.saturating_sub(1))
            + 1;
        let row = ((local_y / self.line_height.max(1.0)).floor() as usize)
            .min(self.rows.saturating_sub(1))
            + 1;
        Some((row, col))
    }

    /// Converts window-space logical coordinates to 0-based `(abs_line, col)` for local selection.
    pub fn hit_test_logical(
        &self,
        win_x: f32,
        win_y: f32,
        scroll_offset_y: f32,
        total_rows: usize,
    ) -> (usize, usize) {
        let local_x = (win_x - self.origin_x - self.padding).max(0.0);
        let local_y = (win_y - self.origin_y - self.padding + scroll_offset_y).max(0.0);
        let col = ((local_x / self.cell_width.max(1.0)).floor() as usize)
            .min(self.cols.saturating_sub(1));
        let line = ((local_y / self.line_height.max(1.0)).floor() as usize)
            .min(total_rows.saturating_sub(1));
        (line, col)
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct TerminalSelection {
    pub start_line: usize,
    pub start_col: usize,
    pub end_line: usize,
    pub end_col: usize,
    pub rectangular: bool,
}

#[cfg(feature = "monitoring-acceptance")]
type TerminalViewportObserver =
    std::rc::Rc<std::cell::RefCell<std::collections::HashMap<u64, TerminalViewportGeometry>>>;

struct TerminalPane {
    id: u64,
    name: String,
    #[allow(dead_code)]
    kind: SessionKind,
    terminal: Terminal,
    scroll: gpui::ScrollHandle,
    session: Option<Session>,
    serial_connection: Option<actions::terminal::SerialPaneConnection>,
    imported_ssh_key: Option<imported_ssh_file::ImportedKeyFile>,
    security_key_enrollment: bool,
    message: Option<String>,
    search_open: bool,
    search_input: Entity<TextInput>,
    search_query: String,
    search_matches: Vec<SearchMatch>,
    current_match_idx: Option<usize>,
    search_case_sensitive: bool,
    search_regex: bool,
    search_error: Option<String>,
    session_uuid: String,
    session_generation: u64,
    snippet_context: ui::terminal_tools::PaneSnippetContext,
    vault_id: String,
    host_id: Option<i64>,
    recording_id: Option<String>,
    recording_started_at: Option<String>,
    recording_durable_seq: u64,
    recording_flush_generation: u64,
    recording_state: shellumi_core::RecordingLifecycleState,
    focus_handle: gpui::FocusHandle,
    bell_flash_until: Option<std::time::Instant>,
    has_unread_bell: bool,
    selection: Option<TerminalSelection>,
    viewport_geometry: Option<TerminalViewportGeometry>,
    pressed_mouse_button: Option<u8>,
    is_selecting: bool,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum SftpTabMode {
    DualPane,
    Terminal,
}

impl TerminalPane {
    fn protects_interactive_input(&self) -> bool {
        self.security_key_enrollment || self.imported_ssh_key.is_some()
    }
}

#[derive(Clone, Debug, PartialEq)]
struct SftpBrowserState {
    listing_generation: u64,
    connection_options: SftpConnectOptions,
    host_name: String,
    destination: Option<SshDestination>,
    jump_host: Option<String>,
    loading: bool,
    local_path: String,
    remote_path: String,
    local_entries: Vec<FileEntry>,
    remote_entries: Vec<FileEntry>,
    selected_local: Option<String>,
    selected_remote: Option<String>,
    show_hidden: bool,
    mode: SftpTabMode,
    error: Option<String>,
    status_message: Option<String>,
    queue: TransferQueue,
}

#[allow(dead_code)]
#[derive(Clone)]
pub(crate) struct TabCollabState {
    pub(crate) session_id: uuid::Uuid,
    pub(crate) key: zeroize::Zeroizing<[u8; 32]>,
    pub(crate) outbound_seq: u64,
    pub(crate) last_polled_seq: u64,
    pub(crate) server_url: String,
    pub(crate) token: String,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum SessionTabOrigin {
    Hosts,
    Page(&'static str),
    Session,
}

impl SessionTabOrigin {
    fn capture(page: Option<&'static str>, active_tab: Option<usize>) -> Self {
        match (page, active_tab) {
            (Some(page), _) => Self::Page(page),
            (None, None) => Self::Hosts,
            (None, Some(_)) => Self::Session,
        }
    }
}

struct SessionTab {
    id: u64,
    name: String,
    kind: SessionKind,
    origin: SessionTabOrigin,
    panes: Vec<TerminalPane>,
    active_pane_idx: usize,
    split: Option<SplitDirection>,
    layout_tree: Option<SplitNode>,
    sftp_state: Option<SftpBrowserState>,
    remote_desktop_state: Option<RemoteDesktopState>,
    multiplayer: Option<MultiplayerSession>,
    collab_state: Option<TabCollabState>,
    winrm: Option<ui::winrm_session::WinRmTab>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum HostEditorCategory {
    General,
    Connection,
    Authentication,
    Proxy,
    Advanced,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum HostAuthSourceKind {
    AskOnConnect,
    ExistingIdentity,
    EnterCredentials,
    InheritGroup,
    NoAuthentication,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum HostPersistenceChoice {
    SessionOnly,
    SaveForThisHost,
    SaveInLocalVault,
    SaveAsIdentity,
}

/// Non-secret authentication metadata stored in `protocol_config` (never contains plaintext secrets).
#[derive(Clone, Debug, Default, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub(crate) struct HostAuthMetadata {
    #[serde(default)]
    pub vault_host_password: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub host_secret_ref: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub host_key_path: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub host_passphrase_ref: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub auth_mode: Option<String>,
}

/// Typed persisted authentication state restored when opening an existing host in the editor.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct PersistedHostAuth {
    pub auth_source_kind: HostAuthSourceKind,
    pub credential_kind: shellumi_core::CredentialKind,
    pub persistence_choice: HostPersistenceChoice,
    pub host_secret_ref: Option<String>,
    pub host_key_path: Option<String>,
    pub host_passphrase_ref: Option<String>,
    pub has_host_secret: bool,
    pub has_host_passphrase: bool,
}

impl PersistedHostAuth {
    pub fn from_host(
        protocol: ConnectionProtocol,
        identity_id: Option<i64>,
        protocol_config: Option<&str>,
    ) -> Self {
        let caps = shellumi_core::ProtocolCapabilities::for_protocol(protocol);
        let auth_meta = protocol_config
            .and_then(|c| serde_json::from_str::<HostAuthMetadata>(c).ok())
            .unwrap_or_default();
        let host_secret_ref = auth_meta.host_secret_ref;
        let host_key_path = auth_meta.host_key_path;
        let host_passphrase_ref = auth_meta.host_passphrase_ref;
        let has_host_passphrase = host_passphrase_ref.is_some();
        let has_host_credentials = auth_meta.vault_host_password
            || host_secret_ref.is_some()
            || host_key_path.is_some()
            || has_host_passphrase;

        let auth_source_kind = if !caps.allows_saved_identity && !caps.allows_ask_on_connect {
            if caps.allows_no_auth {
                HostAuthSourceKind::NoAuthentication
            } else {
                HostAuthSourceKind::AskOnConnect
            }
        } else if identity_id.is_some() {
            HostAuthSourceKind::ExistingIdentity
        } else if has_host_credentials {
            HostAuthSourceKind::EnterCredentials
        } else if auth_meta.auth_mode.as_deref() == Some("inherit_group") {
            HostAuthSourceKind::InheritGroup
        } else if auth_meta.auth_mode.as_deref() == Some("no_auth") && caps.allows_no_auth {
            HostAuthSourceKind::NoAuthentication
        } else {
            HostAuthSourceKind::AskOnConnect
        };

        let credential_kind = if (host_key_path.is_some() || has_host_passphrase)
            && caps
                .supported_credentials
                .contains(&shellumi_core::CredentialKind::SshKey)
        {
            shellumi_core::CredentialKind::SshKey
        } else {
            caps.supported_credentials
                .first()
                .copied()
                .unwrap_or(shellumi_core::CredentialKind::None)
        };

        let persistence_choice = if auth_meta.vault_host_password {
            HostPersistenceChoice::SaveInLocalVault
        } else if has_host_credentials {
            HostPersistenceChoice::SaveForThisHost
        } else {
            HostPersistenceChoice::SessionOnly
        };

        Self {
            auth_source_kind,
            credential_kind,
            persistence_choice,
            host_secret_ref,
            host_key_path,
            host_passphrase_ref,
            has_host_secret: has_host_credentials,
            has_host_passphrase,
        }
    }
}

#[derive(Clone, Debug)]
pub(crate) enum HostEditEvent {
    SetProtocol(ConnectionProtocol),
    SetWinRmTransport(shellumi_core::winrm::WinRmTransport),
    ToggleWinRmTlsException,
    SelectIdentity(Option<i64>),
    SetAuthSource(HostAuthSourceKind),
    SetCredentialKind(shellumi_core::CredentialKind),
    SetPersistence(HostPersistenceChoice),
    SetSecretUpdateAction(shellumi_core::SecretUpdateAction),
    SetPassphraseUpdateAction(shellumi_core::SecretUpdateAction),
    SetRdColorDepth(u8),
    ToggleLegacyRsaHostKey,
    SetSeparateSshMonitor(bool),
    ToggleRdViewOnly,
    ToggleRdTlsStrict,
    ToggleRdAudio,
    ToggleRdMicrophone,
    SelectSerialPort(String),
    ApplySerialConsolePreset,
    SetSerialDataBits(u8),
    SetSerialParity(shellumi_core::SerialParity),
    SetSerialStopBits(shellumi_core::SerialStopBits),
    SetSerialFlowControl(shellumi_core::SerialFlowControl),
}

struct HostForm {
    draft_generation: u64,
    active_category: HostEditorCategory,
    inspector_expanded: [bool; 5],
    protocol_picker_open: bool,
    identity_picker_open: bool,
    identity_search: Entity<TextInput>,
    auth_source_picker_open: bool,
    group_picker_open: bool,
    group_highlight: Option<usize>,
    group_focus_subscriptions: Option<(gpui::Subscription, gpui::Subscription)>,
    auth_source_explicit: bool,
    host_logo: Option<&'static str>,
    host_logo_picker_open: bool,
    identity_id: Option<i64>,
    id: Option<i64>,
    name: Entity<TextInput>,
    hostname: Entity<TextInput>,
    username: Entity<TextInput>,
    port: Entity<TextInput>,
    port_is_manual: bool,
    group: Entity<TextInput>,
    tags: Entity<TextInput>,
    jump_host: Entity<TextInput>,
    startup_snippet: Entity<TextInput>,
    protocol: ConnectionProtocol,
    protocol_config: Option<String>,
    winrm_transport: shellumi_core::winrm::WinRmTransport,
    winrm_tls_exception: Option<winrm_host_options::WinRmTlsException>,
    auth_source_kind: HostAuthSourceKind,
    credential_kind: shellumi_core::CredentialKind,
    persistence_choice: HostPersistenceChoice,
    auth_password: Entity<TextInput>,
    auth_key_path: Entity<TextInput>,
    auth_passphrase: Entity<TextInput>,
    new_identity_name: Entity<TextInput>,
    new_identity_tags: Entity<TextInput>,
    secret_update_action: shellumi_core::SecretUpdateAction,
    passphrase_update_action: shellumi_core::SecretUpdateAction,
    host_secret_ref: Option<String>,
    host_passphrase_ref: Option<String>,
    has_host_passphrase: bool,
    rd_domain: Entity<TextInput>,
    rd_width: Entity<TextInput>,
    rd_height: Entity<TextInput>,
    rd_color_depth: u8,
    rd_view_only: bool,
    rd_tls_strict: bool,
    rd_enable_audio: bool,
    rd_enable_microphone: bool,
    serial_baud: Entity<TextInput>,
    serial_ports: Option<Vec<String>>,
    serial_picker_open: bool,
    serial_scan_pending: bool,
    invalid_serial_profile: bool,
    serial_data_bits: u8,
    serial_parity: shellumi_core::SerialParity,
    serial_stop_bits: shellumi_core::SerialStopBits,
    serial_flow_control: shellumi_core::SerialFlowControl,
}

fn format_endpoint(username: &str, hostname: &str, port: u16) -> String {
    let hostname = if hostname.parse::<std::net::Ipv6Addr>().is_ok() {
        format!("[{hostname}]")
    } else {
        hostname.to_string()
    };
    if matches!(
        username,
        "" | "-" | shellumi_core::group::INHERITED_USERNAME
    ) {
        format!("{hostname}:{port}")
    } else {
        format!("{username}@{hostname}:{port}")
    }
}

#[cfg(test)]
pub(crate) fn render_terminal_spans(spans: Vec<StyledSpan>, line_height: f32) -> gpui::Div {
    render_themed_terminal_spans(spans, line_height, terminal_theme::Palette::default())
}

fn render_themed_terminal_spans(
    spans: Vec<StyledSpan>,
    line_height: f32,
    palette: terminal_theme::Palette,
) -> gpui::Div {
    let mut line = div()
        .flex()
        .flex_row()
        .h(px(line_height))
        .flex_shrink_0()
        .whitespace_nowrap();
    if spans.is_empty() {
        return line.child(" ");
    }
    for span in spans {
        let color_u32 = palette.resolve(span.fg, palette.foreground);
        let mut el = div().text_color(gpui::rgb(color_u32));
        if span.attrs.bold {
            el = el.font_weight(FontWeight::BOLD);
        }
        if span.attrs.italic {
            el = el.italic();
        }
        if span.attrs.underline {
            el = el.underline();
        }
        if span.attrs.strikethrough {
            el = el.line_through();
        }
        if span.bg != Color::Default {
            let bg_u32 = palette.resolve(span.bg, palette.background);
            el = el.bg(gpui::rgb(bg_u32));
        }
        el = el.child(span.text);
        line = line.child(el);
    }
    line
}

fn is_paste_keystroke(key: &gpui::Keystroke) -> bool {
    (key.modifiers.platform && !key.modifiers.control && key.key.eq_ignore_ascii_case("v"))
        || (key.modifiers.control && key.modifiers.shift && key.key.eq_ignore_ascii_case("v"))
}

fn is_copy_keystroke(key: &gpui::Keystroke) -> bool {
    (key.modifiers.platform && !key.modifiers.control && key.key.eq_ignore_ascii_case("c"))
        || (key.modifiers.control && key.modifiers.shift && key.key.eq_ignore_ascii_case("c"))
}

pub fn encode_paste_bytes(text: &str, bracketed_paste: bool) -> Vec<u8> {
    // Strip embedded bracketed-paste terminator/starter sequences to prevent paste-escape injection.
    let sanitized = text
        .replace("\x1b[200~", "")
        .replace("\x1b[201~", "")
        .replace("\r\n", "\r")
        .replace('\n', "\r");
    if bracketed_paste {
        let mut out = Vec::with_capacity(sanitized.len() + 12);
        out.extend_from_slice(b"\x1b[200~");
        out.extend_from_slice(sanitized.as_bytes());
        out.extend_from_slice(b"\x1b[201~");
        out
    } else {
        sanitized.into_bytes()
    }
}

pub fn encode_mouse_event(
    button_code: u8,
    row_1based: usize,
    col_1based: usize,
    pressed: bool,
    motion: bool,
    modifiers: &gpui::Modifiers,
    modes: &shellumi_terminal::TerminalModes,
) -> Option<Vec<u8>> {
    use shellumi_terminal::MouseTrackingMode;
    if modifiers.shift {
        // Shift overrides remote mouse tracking for local selection.
        return None;
    }
    match modes.mouse_mode {
        MouseTrackingMode::None => return None,
        MouseTrackingMode::X10 => {
            if !pressed || motion {
                return None;
            }
        }
        MouseTrackingMode::Normal => {
            if motion {
                return None;
            }
        }
        MouseTrackingMode::ButtonMotion => {
            if motion && button_code == 3 {
                return None;
            }
        }
        MouseTrackingMode::AnyMotion => {}
    }

    let mut cb = button_code;
    if motion {
        cb |= 32;
    }
    if modifiers.shift {
        cb |= 4;
    }
    if modifiers.alt {
        cb |= 8;
    }
    if modifiers.control {
        cb |= 16;
    }

    let col = col_1based.max(1);
    let row = row_1based.max(1);
    if modes.sgr_mouse {
        let suffix = if pressed || motion { 'M' } else { 'm' };
        Some(format!("\x1b[<{cb};{col};{row}{suffix}").into_bytes())
    } else {
        let code = if !pressed && !motion { 3 } else { cb };
        let b = code.saturating_add(32);
        let cx = (col.min(223) as u8).saturating_add(32);
        let cy = (row.min(223) as u8).saturating_add(32);
        Some(vec![0x1b, b'[', b'M', b, cx, cy])
    }
}

pub fn selected_text_from_terminal(terminal: &Terminal, sel: TerminalSelection) -> String {
    let grid = terminal.grid();
    let scrollback_len = grid.scrollback_count();
    let total_rows = scrollback_len + grid.rows();
    if total_rows == 0 {
        return String::new();
    }
    let ((r0, c0), (r1, c1)) = if (sel.start_line, sel.start_col) <= (sel.end_line, sel.end_col) {
        ((sel.start_line, sel.start_col), (sel.end_line, sel.end_col))
    } else {
        ((sel.end_line, sel.end_col), (sel.start_line, sel.start_col))
    };
    let r0 = r0.min(total_rows - 1);
    let r1 = r1.min(total_rows - 1);

    let mut out = String::new();
    for line_idx in r0..=r1 {
        let (spans, wrapped) = if line_idx < scrollback_len {
            (
                grid.scrollback_row_spans(line_idx).unwrap_or_default(),
                grid.is_scrollback_row_wrapped(line_idx),
            )
        } else {
            let sr = line_idx - scrollback_len;
            (
                grid.row_spans(sr).unwrap_or_default(),
                grid.is_row_wrapped(sr),
            )
        };
        let row_str: String = spans
            .into_iter()
            .filter(|s| !s.attrs.hidden)
            .map(|s| s.text)
            .collect();
        let chars: Vec<char> = row_str.chars().collect();
        let start_c = if sel.rectangular {
            c0.min(c1)
        } else if line_idx == r0 {
            c0
        } else {
            0
        };
        let end_c = if sel.rectangular {
            c0.max(c1).saturating_add(1)
        } else if line_idx == r1 {
            c1.saturating_add(1)
        } else {
            chars.len()
        };
        let s = start_c.min(chars.len());
        let e = end_c.min(chars.len());
        for ch in &chars[s..e] {
            out.push(*ch);
        }
        if line_idx < r1 && (sel.rectangular || !wrapped) {
            out.push('\n');
        }
    }
    out
}

fn xterm_modifier_param(modifiers: &gpui::Modifiers) -> u8 {
    let mut m = 1u8;
    if modifiers.shift {
        m += 1;
    }
    if modifiers.alt {
        m += 2;
    }
    if modifiers.control {
        m += 4;
    }
    m
}

fn key_bytes(key: &gpui::Keystroke) -> Option<Vec<u8>> {
    key_bytes_for_modes(key, &shellumi_terminal::TerminalModes::default())
}

pub fn key_bytes_for_modes(
    key: &gpui::Keystroke,
    modes: &shellumi_terminal::TerminalModes,
) -> Option<Vec<u8>> {
    if key.modifiers.platform {
        return None;
    }
    // Preserve AltGr / international composed characters on Windows/Linux (ctrl + alt + key_char)
    if key.modifiers.control && key.modifiers.alt {
        if let Some(ref kc) = key.key_char {
            if !kc.is_empty() && !kc.chars().all(|c| c.is_control()) {
                return Some(kc.as_bytes().to_vec());
            }
        }
    }
    if key.modifiers.control && !key.modifiers.alt {
        let lower = key.key.to_ascii_lowercase();
        if lower == "space" || lower == "@" || lower == "2" {
            return Some(vec![0x00]);
        }
        match lower.as_str() {
            "[" => return Some(vec![0x1b]),
            "\\" => return Some(vec![0x1c]),
            "]" => return Some(vec![0x1d]),
            "^" | "6" => return Some(vec![0x1e]),
            "_" | "-" => return Some(vec![0x1f]),
            _ => {}
        }
        let ascii = lower.as_bytes();
        if ascii.len() == 1 && ascii[0].is_ascii_alphabetic() {
            return Some(vec![ascii[0] - b'a' + 1]);
        }
    }

    let mod_param = xterm_modifier_param(&key.modifiers);
    let has_mod = mod_param > 1;
    let bytes = match key.key.to_ascii_lowercase().as_str() {
        "space" | " " => vec![b' '],
        "enter" => vec![b'\r'],
        "backspace" => vec![0x7f],
        "tab" => {
            if key.modifiers.shift {
                return Some(b"\x1b[Z".to_vec());
            }
            vec![b'\t']
        }
        "escape" => vec![0x1b],
        "up" => {
            if has_mod {
                return Some(format!("\x1b[1;{mod_param}A").into_bytes());
            } else if modes.application_cursor {
                return Some(b"\x1bOA".to_vec());
            } else {
                return Some(b"\x1b[A".to_vec());
            }
        }
        "down" => {
            if has_mod {
                return Some(format!("\x1b[1;{mod_param}B").into_bytes());
            } else if modes.application_cursor {
                return Some(b"\x1bOB".to_vec());
            } else {
                return Some(b"\x1b[B".to_vec());
            }
        }
        "right" => {
            if has_mod {
                return Some(format!("\x1b[1;{mod_param}C").into_bytes());
            } else if modes.application_cursor {
                return Some(b"\x1bOC".to_vec());
            } else {
                return Some(b"\x1b[C".to_vec());
            }
        }
        "left" => {
            if has_mod {
                return Some(format!("\x1b[1;{mod_param}D").into_bytes());
            } else if modes.application_cursor {
                return Some(b"\x1bOD".to_vec());
            } else {
                return Some(b"\x1b[D".to_vec());
            }
        }
        "home" => {
            if has_mod {
                return Some(format!("\x1b[1;{mod_param}H").into_bytes());
            } else if modes.application_cursor {
                return Some(b"\x1bOH".to_vec());
            } else {
                return Some(b"\x1b[H".to_vec());
            }
        }
        "end" => {
            if has_mod {
                return Some(format!("\x1b[1;{mod_param}F").into_bytes());
            } else if modes.application_cursor {
                return Some(b"\x1bOF".to_vec());
            } else {
                return Some(b"\x1b[F".to_vec());
            }
        }
        "pageup" => {
            return Some(if has_mod {
                format!("\x1b[5;{mod_param}~").into_bytes()
            } else {
                b"\x1b[5~".to_vec()
            });
        }
        "pagedown" => {
            return Some(if has_mod {
                format!("\x1b[6;{mod_param}~").into_bytes()
            } else {
                b"\x1b[6~".to_vec()
            });
        }
        "delete" => {
            return Some(if has_mod {
                format!("\x1b[3;{mod_param}~").into_bytes()
            } else {
                b"\x1b[3~".to_vec()
            });
        }
        "f1" => {
            return Some(if has_mod {
                format!("\x1b[1;{mod_param}P").into_bytes()
            } else {
                b"\x1bOP".to_vec()
            });
        }
        "f2" => {
            return Some(if has_mod {
                format!("\x1b[1;{mod_param}Q").into_bytes()
            } else {
                b"\x1bOQ".to_vec()
            });
        }
        "f3" => {
            return Some(if has_mod {
                format!("\x1b[1;{mod_param}R").into_bytes()
            } else {
                b"\x1bOR".to_vec()
            });
        }
        "f4" => {
            return Some(if has_mod {
                format!("\x1b[1;{mod_param}S").into_bytes()
            } else {
                b"\x1bOS".to_vec()
            });
        }
        "f5" | "f6" | "f7" | "f8" | "f9" | "f10" | "f11" | "f12" => {
            let code = match key.key.to_ascii_lowercase().as_str() {
                "f5" => 15,
                "f6" => 17,
                "f7" => 18,
                "f8" => 19,
                "f9" => 20,
                "f10" => 21,
                "f11" => 23,
                _ => 24,
            };
            return Some(if has_mod {
                format!("\x1b[{code};{mod_param}~").into_bytes()
            } else {
                format!("\x1b[{code}~").into_bytes()
            });
        }
        _ => {
            if key.modifiers.function {
                return None;
            }
            key.key_char.as_ref()?.as_bytes().to_vec()
        }
    };
    if key.modifiers.alt && !key.modifiers.control {
        let mut alt = vec![0x1b];
        alt.extend(bytes);
        Some(alt)
    } else {
        Some(bytes)
    }
}

impl Shellumi {
    fn new(database: Option<String>, window: &mut Window, cx: &mut Context<Self>) -> Self {
        Self::new_with_vault(
            database,
            shellumi_storage::LEGACY_LOCAL_VAULT_ID.to_string(),
            "Personal".to_string(),
            window,
            cx,
        )
    }

    pub(crate) fn new_with_vault(
        database: Option<String>,
        vault_id: String,
        vault_name: String,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) -> Self {
        #[cfg(target_os = "windows")]
        ui::window_chrome::set_windows_app_icon(window);
        cx.on_release(|app, _| {
            app.cancel_update_transfer();
            app.invalidate_invitation_scope();
            app.drive_auto.cancel();
        })
        .detach();
        cx.on_app_quit(|app, cx| {
            app.cancel_update_transfer();
            app.drive_auto.cancel();
            app.finalize_all_active_recordings("Application quit", cx);
            app.invalidate_invitation_scope();
            app.inspector_coordinator.invalidate_scope();
            std::future::ready(())
        })
        .detach();
        if let Some(database) = database.clone() {
            cx.defer(move |cx| system_tray::main_window_ready(database, cx));
        }
        let entity = cx.entity().downgrade();
        window.on_window_should_close(cx, move |window, cx| {
            let Some(entity) = entity.upgrade() else {
                return true;
            };
            entity.update(cx, |app, cx| app.handle_window_close_request(window, cx))
        });
        let focus = cx.focus_handle();
        window.focus(&focus);
        let search_input =
            cx.new(|cx| TextInput::new(cx, "", "Filter hosts by name, host, group, or tag…"));
        let quick_connect_input =
            cx.new(|cx| TextInput::new(cx, "", "Find a host or ssh user@hostname...").bare());
        let terminal_split_search =
            cx.new(|cx| TextInput::new(cx, "", "Search name, address, group, tag or protocol…"));
        cx.observe(&terminal_split_search, |_, _, cx| cx.notify())
            .detach();
        cx.observe(&search_input, |_, _, cx| cx.notify()).detach();
        cx.observe(&quick_connect_input, |app, _, cx| {
            app.quick_connect_error = None;
            cx.notify();
        })
        .detach();
        let quick_connect_popover_focus = cx.focus_handle();
        cx.on_focus_out(&quick_connect_popover_focus, window, |app, _, _, cx| {
            if app.quick_connect_popover_open {
                app.quick_connect_popover_open = false;
                cx.notify();
            }
        })
        .detach();
        let sidebar_collapsed = app_appearance::load_sidebar(database.as_deref());
        use app_appearance::InventorySection;
        let load_list = |section| app_appearance::load_inventory_list(database.as_deref(), section);
        let mut desktop = desktop::DesktopUi::new(cx);
        desktop.keychain_list = load_list(InventorySection::Keychain);
        desktop.known_hosts_list = load_list(InventorySection::KnownHosts);
        desktop.snippets_list = load_list(InventorySection::Snippets);
        desktop.workspaces_list = load_list(InventorySection::Workspaces);
        desktop.tunnels_list = load_list(InventorySection::Tunnels);
        desktop.recordings_list = load_list(InventorySection::Recordings);
        let view_mode = if load_list(InventorySection::Hosts) {
            HostViewMode::List
        } else {
            HostViewMode::Grid
        };
        Self {
            sftp_jobs: std::collections::HashMap::new(),
            connection_ops: ConnectionOpRegistry {
                ops: std::collections::HashMap::new(),
                next_op_id: 1,
                host_revisions: std::collections::HashMap::new(),
                ssh_password_handoffs: Vec::new(),
            },
            rd_credential_edit_gen: std::collections::HashMap::new(),
            shared_rdp_selections: std::collections::HashMap::new(),
            shared_rdp_cancel: std::collections::HashMap::new(),
            desktop,
            terminal_resources: terminal_resources::TerminalResources::default(),
            host_reachability: host_reachability::HostReachability::default(),
            database,
            hosts: HostState::NoDatabase,
            selected_host_id: None,
            selected_group: None,
            page: None,
            startup_view_resolved: false,
            focus,
            form: None,
            form_error: None,
            saving: false,
            tabs: Vec::new(),
            active_tab_idx: None,
            next_tab_id: 0,
            search_input,
            quick_connect_input,
            quick_connect_error: None,
            quick_connect_popover_open: false,
            quick_connect_popover_focus,
            snippets: Vec::new(),
            snippet_package_specs: Vec::new(),
            terminal_tools_tab: None,
            terminal_tool: ui::terminal_tools::TerminalTool::default(),
            workspaces: Vec::new(),
            identities: Vec::new(),
            tunnels: Vec::new(),
            tunnel_runtime: Default::default(),
            tunnel_log: None,
            pending_tunnel_delete: Default::default(),
            cloud_providers: Vec::new(),
            team_members: Vec::new(),
            enrolled_devices: Vec::new(),
            incomplete_enrollments: Vec::new(),
            has_pending_device_replacements: false,
            team_invite_token_input: None,
            team_enrollment_busy: false,
            team_enrollment_error: None,
            member_key_choices: None,
            pending_device_revoke: None,
            pending_device_replace: None,
            invite_scope: None,
            pending_invitation_inspector: None,
            invitation_generation: Default::default(),
            last_created_invite: None,
            broadcast_manager: BroadcastManager::new(0),
            broadcast_warning: None,
            sync_status: AppSyncStatus::LocalOnly,
            drive_sync_in_progress: false,
            drive_auto: Default::default(),
            drive_consent: None,
            conflict_modal: None,
            snippet_modal: None,
            snippet_targets: Default::default(),
            batch_modal: None,
            command_palette: None,
            sync_scheduler: shellumi_core::SyncScheduler::default(),
            team_modal: None,
            infra_modal: None,
            diagnostics_modal: None,
            mobile_modal: None,
            shell_integration_settings: ShellIntegrationSettingsState::default(),
            session_replay_modal: None,
            tunnel_modal: None,
            create_vault_modal: None,
            unlock_vault_modal: None,
            setup_wizard_modal: None,
            #[cfg(any(target_os = "linux", target_os = "windows"))]
            chrome_drag_start: None,
            sidebar_collapsed,
            sidebar_toggle_focus: cx.focus_handle().tab_stop(true),
            sidebar_save_pending: false,
            vault_dropdown_open: false,
            active_vault: vault_name.clone(),
            active_vault_id: vault_id.clone(),
            active_vault_keys: std::collections::HashMap::new(),
            shared_editor: actions::shared_editor::SharedEditorState::default(),
            is_server_sync_in_progress: false,
            shared_desktop_projection: None,
            server_ws_status: None,
            active_ws_client: None,
            available_vaults: vec![actions::VaultContextSummary {
                id: vault_id.clone(),
                name: vault_name,
                is_remote: false,
                server_url: None,
                server_vault_id: None,
                is_locked: false,
            }],
            sftp_left_pane: {
                let home_dir = shellumi_core::local_home_dir()
                    .to_string_lossy()
                    .into_owned();
                let entries = list_local_directory(&home_dir, false).unwrap_or_default();
                let capacity = shellumi_core::local_disk_capacity(std::path::Path::new(&home_dir));
                SftpPaneView {
                    host: Some(SftpPaneHost::Local),
                    current_path: home_dir,
                    entries,
                    capacity,
                    ..Default::default()
                }
            },
            sftp_right_pane: SftpPaneView::default(),
            sftp_controller: sftp_controller::SftpController::locked(),
            retired_sftp_browsers: std::collections::HashMap::new(),
            sftp_transfer_drawer_open: false,
            sftp_split_ratio: 0.5,
            sftp_narrow_active_left: true,
            sftp_editors: Vec::new(),
            active_sftp_editor_idx: None,
            view_mode,
            view_mode_menu_open: false,
            sort_mode: HostSortMode::Newest,
            sort_menu_open: false,
            tag_filter_popover_open: false,
            active_tag_filter: None,
            profile_menu_open: false,
            invite_modal: None,
            group_inspector: None,
            identity_modal: None,
            sftp_context_menu: None,
            sftp_modal: None,
            delete_confirm: None,
            inspector_coordinator: ui::inspector::InspectorCoordinator::new(),
            current_inspector_width: Some(crate::ui::layout::INSPECTOR_PREFERRED_WIDTH),
            measured_workspace_width: None,
            layout_epoch: 0,
            last_window_geometry: None,
            #[cfg(feature = "monitoring-acceptance")]
            terminal_viewport_observer: Default::default(),
            last_inspector_layout_sig: None,
            vault_load_generation: 0,
            tab_overflow_menu_open: false,
            tab_overflow_x: 220.0,
            snippet_form: None,
            tunnel_form: None,
            workspace_form: None,
            vault_form: None,
            provider_form: None,
            team_form: None,
            pending_window_action: None,
            pending_terminal_split: None,
            terminal_split_search,
            approved_close_once: false,
            rd_canvas_submitted: std::collections::HashMap::new(),
            rd_canvas_measurements: std::collections::HashMap::new(),
            rd_pan_state: std::collections::HashMap::new(),
            rd_resize_state: std::collections::HashMap::new(),
            rd_input_controllers: std::collections::HashMap::new(),
            rd_focus_handles: std::collections::HashMap::new(),
            rd_view_only_transition_seq: 0,
            rd_keyboard_mapping: shellumi_remote_desktop::KeyboardMappingMode::default(),
            rd_transfers: std::collections::HashMap::new(),
            clipboard_window_id: window.window_handle().window_id(),
            rd_clipboard_brokers: std::collections::HashMap::new(),
            rd_auto_file_clipboards: std::collections::HashMap::new(),
            rd_file_clipboard_watch: None,
            vault_trigger_bounds: None,
            tab_overflow_trigger_bounds: None,
            pending_rotation_recoveries: Vec::new(),
            startup_ready_tx: None,
            side_panel_focus: cx.focus_handle(),
            failed_recordings: Vec::new(),
            bell_audio: bell_audio::BellAudioService::new(),
            next_replay_modal_id: 0,
            replay_list_request_id: 0,
            replay_timeline_focus: cx.focus_handle().tab_stop(true),
            replay_screen_scroll: gpui::ScrollHandle::new(),
        }
    }

    /// Opens an independent application window bound to the specified vault context.
    pub(crate) fn open_vault_in_new_window(
        &mut self,
        vault_id: String,
        vault_name: String,
        cx: &mut Context<Self>,
    ) {
        let database = self.database.clone();
        let bounds = Bounds::centered(None, size(px(1440.0), px(900.0)), cx);
        let server_url = self
            .available_vaults
            .iter()
            .find(|v| v.id == vault_id)
            .and_then(|v| v.server_url.as_deref());
        let title = if let Some(url) = server_url {
            format!("Shellumi — {vault_name} ({url})")
        } else {
            format!("Shellumi — {vault_name}")
        };
        let _ = cx.open_window(
            ui::window_chrome::shellumi_window_options(title, bounds),
            |window, cx| {
                let view = cx
                    .new(|cx| Shellumi::new_with_vault(database, vault_id, vault_name, window, cx));
                view.update(cx, |app, cx| {
                    app.start_storage(false, cx);
                });
                view
            },
        );
        cx.activate(true);
    }

    // --- Group Inspector, Identity, Sorting, and Invite Handlers ---
}

fn host_form_field(label: &'static str, input: Entity<TextInput>) -> gpui::Div {
    div()
        .flex_1()
        .min_w_0()
        .flex()
        .flex_col()
        .gap_1()
        .child(
            div()
                .text_sm()
                .text_color(rgb(MacTheme::TEXT_SECONDARY))
                .child(label),
        )
        .child(input)
}

#[allow(dead_code)]
fn host_detail(label: &'static str, value: String) -> gpui::Div {
    div()
        .flex()
        .justify_between()
        .gap_2()
        .border_b_1()
        .border_color(rgb(MacTheme::BORDER))
        .pb_2()
        .child(
            div()
                .text_xs()
                .text_color(rgb(MacTheme::TEXT_SECONDARY))
                .child(label),
        )
        .child(
            div()
                .text_xs()
                .text_color(rgb(MacTheme::TEXT_PRIMARY))
                .child(value),
        )
}

pub(crate) fn resolve_icon_path(
    name: &str,
    is_active: bool,
    size_px: u32,
) -> Option<std::path::PathBuf> {
    crate::ui::icon::resolve_icon_path(name, is_active, size_px)
}

pub(crate) fn resolve_folder_icon_path(name: &str) -> Option<std::path::PathBuf> {
    let icon_name = match name {
        "Documents" => "folder_documents",
        "Downloads" => "folder_downloads",
        "Desktop" => "folder_desktop",
        "Movies" => "folder_movies",
        "Music" => "folder_music",
        "Pictures" => "folder_pictures",
        "Applications" => "folder_applications",
        "Public" => "folder_public",
        _ => "folder",
    };
    let filename = format!("{icon_name}.png");
    if let Ok(exe) = std::env::current_exe() {
        if let Some(parent) = exe.parent() {
            let bundle_path = parent.join("../Resources/file_icons").join(&filename);
            if bundle_path.exists() {
                return Some(bundle_path);
            }
        }
    }
    let local = std::path::PathBuf::from("resources/file_icons").join(&filename);
    if local.exists() {
        return Some(local);
    }
    None
}

pub(crate) fn resolve_file_icon_path(entry: &FileEntry) -> Option<std::path::PathBuf> {
    let icon_name = if entry.kind == FileKind::Directory {
        match entry.name.as_str() {
            "Documents" => "folder_documents",
            "Downloads" => "folder_downloads",
            "Desktop" => "folder_desktop",
            "Movies" => "folder_movies",
            "Music" => "folder_music",
            "Pictures" => "folder_pictures",
            "Applications" => "folder_applications",
            "Public" => "folder_public",
            _ => "folder",
        }
    } else {
        let ext = std::path::Path::new(&entry.name)
            .extension()
            .and_then(|e| e.to_str())
            .unwrap_or("")
            .to_lowercase();
        match ext.as_str() {
            "txt" | "md" | "log" | "csv" | "conf" | "ini" | "env" => "text",
            "png" | "jpg" | "jpeg" | "gif" | "webp" | "svg" | "bmp" | "ico" => "image",
            "mp3" | "wav" | "aac" | "flac" | "m4a" | "ogg" => "audio",
            "mp4" | "mkv" | "mov" | "avi" | "webm" => "video",
            "rs" | "js" | "ts" | "py" | "c" | "cpp" | "h" | "go" | "java" | "sh" | "zsh"
            | "bash" | "json" | "toml" | "yaml" | "yml" | "html" | "css" => "code",
            "bin" | "app" | "dmg" | "pkg" | "exe" => "executable",
            "ttf" | "otf" | "woff" | "woff2" => "font",
            _ => {
                if entry.permissions.map(|p| p & 0o111 != 0).unwrap_or(false) {
                    "executable"
                } else {
                    "document"
                }
            }
        }
    };
    let filename = format!("{icon_name}.png");
    if let Ok(exe) = std::env::current_exe() {
        if let Some(parent) = exe.parent() {
            let bundle_path = parent.join("../Resources/file_icons").join(&filename);
            if bundle_path.exists() {
                return Some(bundle_path);
            }
        }
    }
    let local = std::path::PathBuf::from("resources/file_icons").join(&filename);
    if local.exists() {
        return Some(local);
    }
    None
}

fn resolve_logo_path() -> Option<std::path::PathBuf> {
    if let Some(logo_icon) = resolve_icon_path("shellumi_logo", true, 64) {
        return Some(logo_icon);
    }
    if let Some(terminal_icon) = resolve_icon_path("terminal", false, 64) {
        return Some(terminal_icon);
    }
    if let Ok(exe) = std::env::current_exe() {
        if let Some(parent) = exe.parent() {
            let candidate = parent.join("../Resources/logo.png");
            if candidate.exists() {
                return Some(candidate);
            }
        }
    }
    let local = std::path::PathBuf::from("resources/logo.png");
    if local.exists() {
        return Some(local);
    }
    None
}

pub(crate) fn format_file_timestamp(secs_opt: Option<u64>) -> String {
    let Some(secs) = secs_opt else {
        return "--".to_string();
    };
    let total_secs = secs;
    let days = total_secs / 86400;
    let day_secs = total_secs % 86400;
    let hour = (day_secs / 3600) % 24;
    let minute = (day_secs % 3600) / 60;

    let z = days as i64 + 719468;
    let era = (if z >= 0 { z } else { z - 146096 }) / 146097;
    let doe = (z - era * 146097) as u32;
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146096) / 365;
    let y = yoe as i64 + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let y = if m <= 2 { y + 1 } else { y };

    let am_pm = if hour >= 12 { "PM" } else { "AM" };
    let hour12 = match hour % 12 {
        0 => 12,
        h => h,
    };
    format!("{}/{}/{}, {}:{:02} {}", m, d, y, hour12, minute, am_pm)
}

fn responsive_card_width(available: f32, min_width: f32, gap: f32) -> f32 {
    let columns = (((available + gap) / (min_width + gap)).floor() as usize).max(1);
    ((available - gap * (columns - 1) as f32) / columns as f32).max(0.0)
}

fn dismiss_editor<T>(editor: &mut Option<T>, busy: bool) -> bool {
    if editor.is_none() {
        return false;
    }
    if !busy {
        *editor = None;
    }
    true
}

fn sftp_valid_transfer_names(files: &[String]) -> bool {
    !files.is_empty() && files.iter().all(|name| PathUtils::is_safe_file_name(name))
}

impl Shellumi {
    fn workspace_sidebar(
        &self,
        _active: &'static str,
        cx: &mut Context<Self>,
    ) -> gpui::Stateful<gpui::Div> {
        let nav_items = [
            ("Overview", "infrastructure", "⌂"),
            ("Hosts", "hosts", "🖧"),
            ("Keychain", "keychain", "🔑"),
            ("Port Forwarding", "port_forwarding", "⇄"),
            ("Snippets", "snippets", "{ }"),
            ("Workspaces", "workspaces", "▦"),
            ("Known Hosts", "known_hosts", "◉"),
            ("Integrations", "discovery", "◎"),
            ("Session Logs", "log", "⏱"),
        ];

        if self.sidebar_collapsed {
            // Collapsed Rail (Width: 56px, icon-only)
            let mut rail_links = div()
                .id("sidebar-rail-scroll")
                .overflow_y_scroll()
                .flex_1()
                .min_h_0()
                .flex()
                .flex_col()
                .gap_2()
                .items_center();

            for (page, icon_name, glyph) in nav_items {
                let label = if page == "Integrations" {
                    "Discovery"
                } else {
                    page
                };
                let is_sel = if page == "Hosts" {
                    self.page.is_none() && self.active_tab_idx.is_none()
                } else {
                    self.page == Some(page)
                };
                let icon_element = if let Some(icon_path) = resolve_icon_path(icon_name, is_sel, 48)
                {
                    div()
                        .w(px(24.0))
                        .h(px(24.0))
                        .child(gpui::img(icon_path).size_full())
                        .into_any_element()
                } else {
                    div().child(glyph).into_any_element()
                };
                let item = div()
                    .id(gpui::SharedString::from(format!("nav-rail-{page}")))
                    .w(px(38.0))
                    .h(px(38.0))
                    .rounded_lg()
                    .flex()
                    .items_center()
                    .justify_center()
                    .cursor_pointer()
                    .bg(if is_sel {
                        rgb(MacTheme::SURFACE_ACTIVE)
                    } else {
                        rgba(0x00000000)
                    })
                    .text_color(if is_sel {
                        rgb(MacTheme::ACCENT_BLUE)
                    } else {
                        rgb(MacTheme::TEXT_SECONDARY)
                    })
                    .hover(|s| {
                        s.bg(rgb(MacTheme::SURFACE_HOVER))
                            .text_color(rgb(MacTheme::TEXT_PRIMARY))
                    })
                    .tooltip(move |_, cx| {
                        cx.new(|_| shellumi_ui::components::button::AppTooltip(label.into()))
                            .into()
                    })
                    .on_click(cx.listener(move |app, _, window, cx| {
                        app.navigate_page(page, Some(window), cx);
                    }))
                    .child(icon_element);
                rail_links = rail_links.child(if is_sel {
                    shellumi_ui::motion::selection(
                        item,
                        gpui::SharedString::from(format!("rail-active-{page}")),
                        self.desktop.preferences.animations_enabled,
                        rgb(MacTheme::SURFACE_ACTIVE).into(),
                    )
                } else {
                    item.into_any_element()
                });
            }

            return div()
                .id("sidebar-rail")
                .w(px(MacTheme::SIDEBAR_RAIL_WIDTH))
                .h_full()
                .flex_shrink_0()
                .bg(rgb(MacTheme::SIDEBAR_BG))
                .border_r_1()
                .border_color(rgb(MacTheme::SEPARATOR))
                .flex()
                .flex_col()
                .items_center()
                .py_3()
                .gap_3()
                .child(rail_links)
                .child(
                    div()
                        .id("nav-rail-settings")
                        .w(px(38.0))
                        .h(px(38.0))
                        .rounded_lg()
                        .flex()
                        .items_center()
                        .justify_center()
                        .cursor_pointer()
                        .text_color(rgb(MacTheme::TEXT_SECONDARY))
                        .hover(|s| {
                            s.bg(rgb(MacTheme::SURFACE_HOVER))
                                .text_color(rgb(MacTheme::TEXT_PRIMARY))
                        })
                        .on_click(cx.listener(|app, _, window, cx| {
                            app.navigate_page("Settings", Some(window), cx)
                        }))
                        .child(
                            if let Some(icon_path) =
                                resolve_icon_path("settings", self.page == Some("Settings"), 48)
                            {
                                div()
                                    .w(px(22.0))
                                    .h(px(22.0))
                                    .child(gpui::img(icon_path).size_full())
                                    .into_any_element()
                            } else {
                                crate::ui::icon::Icon::new(crate::ui::icon::IconName::Settings)
                                    .size(22.0)
                                    .active(self.page == Some("Settings"))
                                    .into_any_element()
                            },
                        ),
                );
        }

        // Expanded Sidebar (Width: 200px)
        let mut nav_links = div()
            .id("navigation-scroll")
            .flex_1()
            .min_h_0()
            .overflow_y_scroll()
            .flex()
            .flex_col()
            .gap_0p5();

        for (page, icon_name, glyph) in nav_items {
            let label = if page == "Integrations" {
                "Discovery"
            } else {
                page
            };
            let is_sel = if page == "Hosts" {
                self.page.is_none() && self.active_tab_idx.is_none()
            } else {
                self.page == Some(page)
            };
            let icon_element = if let Some(icon_path) = resolve_icon_path(icon_name, is_sel, 48) {
                div()
                    .w(px(26.0))
                    .h(px(26.0))
                    .child(gpui::img(icon_path).size_full())
                    .into_any_element()
            } else {
                div()
                    .w(px(22.0))
                    .text_xs()
                    .text_color(if is_sel {
                        rgb(MacTheme::ACCENT_BLUE)
                    } else {
                        rgb(MacTheme::TEXT_TERTIARY)
                    })
                    .child(glyph)
                    .into_any_element()
            };
            let item = div()
                .id(gpui::SharedString::from(format!("nav-{page}")))
                .flex()
                .items_center()
                .gap_2p5()
                .px_3()
                .py_2()
                .rounded_md()
                .text_xs()
                .cursor_pointer()
                .bg(if is_sel {
                    rgb(MacTheme::SURFACE_ACTIVE)
                } else {
                    rgba(0x00000000)
                })
                .text_color(if is_sel {
                    rgb(MacTheme::TEXT_PRIMARY)
                } else {
                    rgb(MacTheme::TEXT_SECONDARY)
                })
                .font_weight(if is_sel {
                    FontWeight::SEMIBOLD
                } else {
                    FontWeight::NORMAL
                })
                .hover(|style| {
                    if !is_sel {
                        style
                            .bg(rgb(MacTheme::SURFACE_HOVER))
                            .text_color(rgb(MacTheme::TEXT_PRIMARY))
                    } else {
                        style
                    }
                })
                .on_click(cx.listener(move |app, _, window, cx| {
                    app.navigate_page(page, Some(window), cx);
                }))
                .child(icon_element)
                .child(label);
            nav_links = nav_links.child(if is_sel {
                shellumi_ui::motion::selection(
                    item,
                    gpui::SharedString::from(format!("nav-active-{page}")),
                    self.desktop.preferences.animations_enabled,
                    rgb(MacTheme::SURFACE_ACTIVE).into(),
                )
            } else {
                item.into_any_element()
            });
        }

        div()
            .id("sidebar-expanded")
            .w(px(MacTheme::SIDEBAR_WIDTH))
            .h_full()
            .flex_shrink_0()
            .min_h_0()
            .flex()
            .flex_col()
            .gap_2()
            .px_2()
            .py_3()
            .bg(rgb(MacTheme::SIDEBAR_BG))
            .border_r_1()
            .border_color(rgb(MacTheme::SEPARATOR))
            .child(nav_links)
            .child(
                div()
                    .id("nav-settings")
                    .flex()
                    .items_center()
                    .gap_2p5()
                    .px_3()
                    .py_2()
                    .rounded_md()
                    .text_xs()
                    .cursor_pointer()
                    .text_color(if self.page == Some("Settings") {
                        rgb(MacTheme::TEXT_PRIMARY)
                    } else {
                        rgb(MacTheme::TEXT_SECONDARY)
                    })
                    .bg(if self.page == Some("Settings") {
                        rgb(MacTheme::SURFACE_ACTIVE)
                    } else {
                        rgba(0x00000000)
                    })
                    .hover(|style| {
                        style
                            .bg(rgb(MacTheme::SURFACE_HOVER))
                            .text_color(rgb(MacTheme::TEXT_PRIMARY))
                    })
                    .on_click(cx.listener(|app, _, window, cx| {
                        app.navigate_page("Settings", Some(window), cx)
                    }))
                    .child(
                        if let Some(icon_path) =
                            resolve_icon_path("settings", self.page == Some("Settings"), 48)
                        {
                            div()
                                .w(px(22.0))
                                .h(px(22.0))
                                .child(gpui::img(icon_path).size_full())
                                .into_any_element()
                        } else {
                            crate::ui::icon::Icon::new(crate::ui::icon::IconName::Settings)
                                .size(18.0)
                                .active(self.page == Some("Settings"))
                                .into_any_element()
                        },
                    )
                    .child("Settings"),
            )
    }
    /// Evaluate whether the current window may close, routing dirty drafts through the
    /// inspector navigation guard (`NavigationRequest::CloseWindow`).
    pub(crate) fn handle_window_close_request(
        &mut self,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) -> bool {
        if self.approved_close_once {
            self.approved_close_once = false;
            self.finalize_all_active_recordings("Window closed", cx);
            self.close_all_winrm_tabs(cx);
            return true;
        }
        // A hidden window stays alive with its draft, sessions and recordings.
        // On unsupported hosts or failed native registration, close normally.
        if system_tray::hide_last_window(window, cx) {
            return false;
        }
        if !self
            .inspector_coordinator
            .request_navigation(ui::inspector::NavigationRequest::CloseWindow)
        {
            tracing::debug!(
                vault_id = %self.active_vault_id,
                "Window close vetoed by dirty inspector guard"
            );
            cx.notify();
            return false;
        }
        self.finalize_all_active_recordings("Window closed", cx);
        self.close_all_winrm_tabs(cx);
        true
    }

    fn render_unified_top_bar(
        &self,
        window: &Window,
        cx: &mut Context<Self>,
    ) -> gpui::Stateful<gpui::Div> {
        let chrome = ui::window_chrome::ChromeMetrics::for_workspace(window);

        let sidebar_toggle = self.workspace_sidebar_is_available().then(|| {
            shellumi_ui::components::button::AppButton::compact_toolbar(
                "titlebar-sidebar-toggle",
                ui::icon::Icon::new(ui::icon::IconName::SidebarToggle)
                    .size(22.0)
                    .hover_switch(true),
                if self.sidebar_collapsed {
                    "Expand sidebar"
                } else {
                    "Collapse sidebar"
                },
                shellumi_ui::components::button::ButtonVariant::Ghost,
                !self.sidebar_collapsed,
            )
            .w(px(30.0))
            .flex_shrink_0()
            .track_focus(&self.sidebar_toggle_focus)
            .on_click(cx.listener(|app, _, _, cx| {
                cx.stop_propagation();
                app.toggle_sidebar_collapsed(cx);
            }))
            .on_key_down(cx.listener(|app, event: &gpui::KeyDownEvent, _, cx| {
                if !event.is_held && matches!(event.keystroke.key.as_str(), "space" | "enter") {
                    cx.stop_propagation();
                    app.toggle_sidebar_collapsed(cx);
                }
            }))
        });
        let sidebar_toggle_width = if sidebar_toggle.is_some() { 38.0 } else { 0.0 };

        let logo_element = if let Some(logo_path) = resolve_logo_path() {
            div()
                .w(px(28.0))
                .h(px(28.0))
                .rounded_md()
                .overflow_hidden()
                .child(gpui::img(logo_path).size_full())
        } else {
            div()
                .w(px(28.0))
                .h(px(28.0))
                .rounded_md()
                .overflow_hidden()
                .child(
                    crate::ui::icon::Icon::new(crate::ui::icon::IconName::ShellumiLogo)
                        .active(true)
                        .size(28.0),
                )
        };
        let branding = div()
            .id("titlebar-branding")
            .h_full()
            .flex()
            .items_center()
            .flex_shrink_0()
            .gap_2()
            .child(logo_element)
            .child(
                div()
                    .text_sm()
                    .font_weight(FontWeight::BOLD)
                    .child("Shellumi"),
            );

        let traffic_spacer = (chrome.left_reserved_width > 0.0).then(|| {
            div()
                .w(px(chrome.left_reserved_width))
                .h_full()
                .flex_shrink_0()
        });

        let vault_bounds_sensor = {
            let view = cx.entity().downgrade();
            gpui::canvas(
                move |bounds, _window, cx| {
                    cx.defer(move |cx| {
                        let _ = view.update(cx, |app, _cx| {
                            app.vault_trigger_bounds = Some(bounds);
                        });
                    });
                },
                |_, _, _, _| {},
            )
            .absolute()
            .inset_0()
        };

        // 1. Split Vault Button: Clicking name returns to main view without menu; clicking arrow toggles menu
        let vault_btn = div()
            .id("topbar-vault-btn-container")
            .relative()
            .flex()
            .items_center()
            .h(px(32.0))
            .rounded_md()
            .bg(if self.vault_dropdown_open {
                rgb(MacTheme::SURFACE_ACTIVE)
            } else {
                rgb(MacTheme::SURFACE)
            })
            .border_1()
            .border_color(rgb(MacTheme::BORDER))
            .child(vault_bounds_sensor)
            .child(
                div()
                    .id("topbar-vault-name-btn")
                    .flex()
                    .items_center()
                    .gap_1p5()
                    .px_2p5()
                    .h_full()
                    .cursor_pointer()
                    .hover(|s| s.bg(rgb(MacTheme::SURFACE_HOVER)))
                    .on_click(cx.listener(|app, _, window, cx| {
                        app.page = None;
                        app.active_tab_idx = None;
                        app.vault_dropdown_open = false;
                        app.navigate_page("Hosts", Some(window), cx);
                    }))
                    .child(
                        if let Some(icon_path) =
                            resolve_icon_path("vaults", self.vault_dropdown_open, 48)
                        {
                            div()
                                .w(px(22.0))
                                .h(px(22.0))
                                .child(gpui::img(icon_path).size_full())
                                .into_any_element()
                        } else {
                            crate::ui::icon::Icon::new(crate::ui::icon::IconName::Vaults)
                                .size(22.0)
                                .active(self.vault_dropdown_open)
                                .into_any_element()
                        },
                    )
                    .child(
                        div()
                            .text_xs()
                            .font_weight(FontWeight::MEDIUM)
                            .text_color(rgb(MacTheme::TEXT_PRIMARY))
                            .child(self.active_vault.clone()),
                    ),
            )
            .child(
                div()
                    .id("topbar-vault-arrow-btn")
                    .px_1p5()
                    .h_full()
                    .flex()
                    .items_center()
                    .cursor_pointer()
                    .hover(|s| s.bg(rgb(MacTheme::SURFACE_HOVER)))
                    .on_click(cx.listener(|app, _, _, cx| {
                        app.vault_dropdown_open = !app.vault_dropdown_open;
                        cx.notify();
                    }))
                    .child(shellumi_ui::components::chevron::down(rgb(
                        MacTheme::TEXT_SECONDARY,
                    ))),
            );

        // 2. SFTP Tab
        let is_sftp_active = self.page == Some("SFTP Files")
            || self
                .active_tab_idx
                .and_then(|i| self.tabs.get(i))
                .map(|t| t.kind == SessionKind::Sftp)
                .unwrap_or(false);

        let sftp_tab = div()
            .id("topbar-tab-sftp")
            .flex()
            .items_center()
            .gap_1p5()
            .px_3()
            .py_1p5()
            .h(px(32.0))
            .rounded_md()
            .text_xs()
            .cursor_pointer()
            .bg(if is_sftp_active {
                rgb(MacTheme::SURFACE_ACTIVE)
            } else {
                rgb(MacTheme::SURFACE)
            })
            .text_color(if is_sftp_active {
                rgb(MacTheme::TEXT_PRIMARY)
            } else {
                rgb(MacTheme::TEXT_SECONDARY)
            })
            .font_weight(if is_sftp_active {
                FontWeight::SEMIBOLD
            } else {
                FontWeight::NORMAL
            })
            .hover(|s| {
                s.bg(rgb(MacTheme::SURFACE_HOVER))
                    .text_color(rgb(MacTheme::TEXT_PRIMARY))
            })
            .on_click(cx.listener(|app, _, window, cx| {
                app.navigate_page("SFTP Files", Some(window), cx);
            }))
            .child(
                if let Some(icon_path) = resolve_icon_path("sftp", is_sftp_active, 48) {
                    div()
                        .w(px(22.0))
                        .h(px(22.0))
                        .child(gpui::img(icon_path).size_full())
                        .into_any_element()
                } else {
                    crate::ui::icon::Icon::new(crate::ui::icon::IconName::Sftp)
                        .size(20.0)
                        .into_any_element()
                },
            )
            .child("SFTP")
            .children(if is_sftp_active {
                Some(
                    div()
                        .id("topbar-close-sftp")
                        .ml_1()
                        .text_color(rgb(MacTheme::TEXT_TERTIARY))
                        .hover(|s| s.text_color(rgb(MacTheme::TEXT_PRIMARY)))
                        .cursor_pointer()
                        .on_click(cx.listener(|app, _, window, cx| {
                            cx.stop_propagation();
                            app.close_active_tab(window, cx);
                        }))
                        .child("✕"),
                )
            } else {
                None
            });

        // Remote Vault Sync Status & "Sync Now" controls
        let sync_badge = if self.is_active_vault_remote() {
            let (status_text, status_color, is_syncing) = match &self.sync_status {
                AppSyncStatus::Syncing => ("Syncing…", rgb(MacTheme::ACCENT_BLUE), true),
                AppSyncStatus::UpToDate { last_sync_time } => {
                    if *last_sync_time > 0 {
                        ("Synced", rgb(MacTheme::TEXT_SECONDARY), false)
                    } else {
                        ("Connected", rgb(MacTheme::TEXT_SECONDARY), false)
                    }
                }
                AppSyncStatus::Error(_) => ("Sync Error", rgb(MacTheme::DANGER), false),
                _ => ("Remote", rgb(MacTheme::TEXT_TERTIARY), false),
            };

            let server_host = self
                .available_vaults
                .iter()
                .find(|v| v.id == self.active_vault_id)
                .and_then(|v| v.server_url.as_deref())
                .map(|url| {
                    if let Some(stripped) = url.strip_prefix("https://") {
                        stripped.trim_end_matches('/')
                    } else if let Some(stripped) = url.strip_prefix("http://") {
                        stripped.trim_end_matches('/')
                    } else {
                        url
                    }
                });

            let mut sync_row = div()
                .id("topbar-sync-controls")
                .flex()
                .items_center()
                .gap_1();

            if let Some(host_str) = server_host {
                sync_row = sync_row.child(
                    div()
                        .id("topbar-server-host-badge")
                        .flex()
                        .items_center()
                        .gap_1()
                        .px_2()
                        .py_1()
                        .rounded_md()
                        .bg(rgb(MacTheme::SURFACE))
                        .border_1()
                        .border_color(rgb(MacTheme::BORDER))
                        .text_xs()
                        .text_color(rgb(MacTheme::TEXT_SECONDARY))
                        .child(
                            crate::ui::icon::Icon::new(crate::ui::icon::IconName::KnownHosts)
                                .size(13.0),
                        )
                        .child(host_str.to_string()),
                );
            }

            sync_row = sync_row
                .child(
                    div()
                        .id("topbar-sync-status-badge")
                        .flex()
                        .items_center()
                        .gap_1()
                        .px_2()
                        .py_1()
                        .rounded_md()
                        .bg(rgba(0x2563eb18))
                        .text_xs()
                        .text_color(status_color)
                        .child(
                            crate::ui::icon::Icon::new(if is_syncing {
                                crate::ui::icon::IconName::ServerSync
                            } else {
                                crate::ui::icon::IconName::CloudSync
                            })
                            .size(13.0),
                        )
                        .child(status_text),
                )
                .child(
                    div()
                        .id("topbar-sync-now-btn")
                        .px_1p5()
                        .py_1()
                        .rounded_md()
                        .text_xs()
                        .cursor_pointer()
                        .text_color(rgb(MacTheme::TEXT_SECONDARY))
                        .hover(|s| {
                            s.bg(rgb(MacTheme::SURFACE_HOVER))
                                .text_color(rgb(MacTheme::TEXT_PRIMARY))
                        })
                        .on_click(cx.listener(|app, _, _, cx| {
                            app.sync_active_vault(cx);
                        }))
                        .child("↻"),
                );

            Some(sync_row)
        } else {
            None
        };

        // 3. Tab bar containing Vault, SFTP and open terminal sessions
        let mut tabs_row = div().flex().items_center().gap_1p5().child(vault_btn);

        if let Some(sync_ctrls) = sync_badge {
            tabs_row = tabs_row.child(sync_ctrls);
        }

        tabs_row = tabs_row.child(sftp_tab);

        let window_w = window.bounds().size.width.to_f64() as f32;
        let total_tabs = self.tabs.len();
        let topbar_geom = ui::layout::calculate_topbar_geometry_with_chrome(
            window_w,
            total_tabs,
            false,
            chrome.total_reserved_width() + 110.0 + sidebar_toggle_width,
        );
        let max_visible_tabs = topbar_geom.max_visible_tabs.clamp(1, 10);
        let active_idx = self.active_tab_idx;

        // When many tabs exist, compute visible slice ensuring active tab is always visible
        let (visible_indices, overflow_count) = if total_tabs > max_visible_tabs {
            let active = active_idx.unwrap_or(0);
            let start = if active >= max_visible_tabs {
                active + 1 - max_visible_tabs
            } else {
                0
            };
            let end = (start + max_visible_tabs).min(total_tabs);
            (
                (start..end).collect::<Vec<_>>(),
                total_tabs.saturating_sub(max_visible_tabs),
            )
        } else {
            ((0..total_tabs).collect::<Vec<_>>(), 0)
        };

        for &idx in &visible_indices {
            let Some(tab) = self.tabs.get(idx) else {
                continue;
            };
            let is_active = self.active_tab_idx == Some(idx) && self.page.is_none();
            let tab_id = tab.id;
            let tab_icon = match tab.kind {
                SessionKind::Local => {
                    if let Some(p) = resolve_icon_path("terminal", is_active, 48) {
                        div()
                            .w(px(18.0))
                            .h(px(18.0))
                            .child(gpui::img(p).size_full())
                            .into_any_element()
                    } else {
                        div().child(">_").into_any_element()
                    }
                }
                SessionKind::Ssh => {
                    if let Some(p) = resolve_icon_path("hosts", is_active, 48) {
                        div()
                            .w(px(18.0))
                            .h(px(18.0))
                            .child(gpui::img(p).size_full())
                            .into_any_element()
                    } else {
                        crate::ui::icon::Icon::new(crate::ui::icon::IconName::Ssh)
                            .size(18.0)
                            .active(is_active)
                            .into_any_element()
                    }
                }
                SessionKind::Serial => {
                    if let Some(p) = resolve_icon_path("serial", is_active, 48) {
                        div()
                            .w(px(18.0))
                            .h(px(18.0))
                            .child(gpui::img(p).size_full())
                            .into_any_element()
                    } else {
                        crate::ui::icon::Icon::new(crate::ui::icon::IconName::Serial)
                            .size(18.0)
                            .active(is_active)
                            .into_any_element()
                    }
                }
                SessionKind::Sftp => {
                    if let Some(p) = resolve_icon_path("sftp", is_active, 48) {
                        div()
                            .w(px(18.0))
                            .h(px(18.0))
                            .child(gpui::img(p).size_full())
                            .into_any_element()
                    } else {
                        crate::ui::icon::Icon::new(crate::ui::icon::IconName::Sftp)
                            .size(18.0)
                            .active(is_active)
                            .into_any_element()
                    }
                }
                SessionKind::Mosh => crate::ui::icon::Icon::new(crate::ui::icon::IconName::Mosh)
                    .size(18.0)
                    .active(is_active)
                    .into_any_element(),
                SessionKind::Telnet | SessionKind::WinRm => {
                    crate::ui::icon::Icon::new(crate::ui::icon::IconName::Terminal)
                        .size(18.0)
                        .active(is_active)
                        .into_any_element()
                }
                SessionKind::RemoteDesktop => {
                    if tab
                        .remote_desktop_state
                        .as_ref()
                        .is_some_and(|r| r.protocol == RemoteDesktopProtocol::Vnc)
                    {
                        crate::ui::icon::Icon::new(crate::ui::icon::IconName::Vnc)
                            .size(18.0)
                            .active(is_active)
                            .into_any_element()
                    } else {
                        crate::ui::icon::Icon::new(crate::ui::icon::IconName::Rdp)
                            .size(18.0)
                            .active(is_active)
                            .into_any_element()
                    }
                }
            };
            let tab_item = div()
                .id(("topbar-tab", tab_id))
                .flex()
                .items_center()
                .gap_1p5()
                .px_2p5()
                .py_1()
                .h(px(32.0))
                .rounded_md()
                .text_xs()
                .cursor_pointer()
                .bg(if is_active {
                    rgb(MacTheme::SURFACE_ACTIVE)
                } else {
                    rgb(MacTheme::SURFACE)
                })
                .text_color(if is_active {
                    rgb(MacTheme::TEXT_PRIMARY)
                } else {
                    rgb(MacTheme::TEXT_SECONDARY)
                })
                .font_weight(if is_active {
                    FontWeight::SEMIBOLD
                } else {
                    FontWeight::NORMAL
                })
                .hover(|s| s.bg(rgb(MacTheme::SURFACE_HOVER)))
                .on_click(cx.listener(move |app, _, window, cx| {
                    app.page = None;
                    app.select_tab(Some(idx), window, cx);
                }))
                .child(tab_icon)
                .child(div().max_w(px(140.0)).truncate().child(tab.name.clone()))
                .child(
                    div()
                        .id(("topbar-close-tab", tab_id))
                        .ml_1()
                        .text_color(rgb(MacTheme::TEXT_TERTIARY))
                        .hover(|s| s.text_color(rgb(MacTheme::TEXT_PRIMARY)))
                        .cursor_pointer()
                        .on_click(cx.listener(move |app, _, window, cx| {
                            app.close_tab(tab_id, window, cx);
                            cx.stop_propagation();
                        }))
                        .child("✕"),
                );
            tabs_row = tabs_row.child(if is_active {
                shellumi_ui::motion::selection(
                    tab_item,
                    ("topbar-tab-active", tab_id),
                    self.desktop.preferences.animations_enabled,
                    rgb(MacTheme::SURFACE_ACTIVE).into(),
                )
            } else {
                tab_item.into_any_element()
            });
        }

        if overflow_count > 0 {
            let overflow_btn_x = 220.0 + (visible_indices.len() as f32 * 140.0);
            let overflow_sensor = {
                let view = cx.entity().downgrade();
                gpui::canvas(
                    move |bounds, _window, cx| {
                        cx.defer(move |cx| {
                            let _ = view.update(cx, |app, _cx| {
                                app.tab_overflow_trigger_bounds = Some(bounds);
                            });
                        });
                    },
                    |_, _, _, _| {},
                )
                .absolute()
                .inset_0()
            };
            tabs_row = tabs_row.child(
                div()
                    .id("topbar-tabs-overflow-btn")
                    .relative()
                    .px_2()
                    .py_1()
                    .h(px(26.0))
                    .rounded_md()
                    .bg(if self.tab_overflow_menu_open {
                        rgb(MacTheme::SURFACE_ACTIVE)
                    } else {
                        rgb(MacTheme::SURFACE)
                    })
                    .border_1()
                    .border_color(rgb(MacTheme::BORDER))
                    .text_xs()
                    .font_weight(FontWeight::MEDIUM)
                    .text_color(if self.tab_overflow_menu_open {
                        rgb(MacTheme::ACCENT_BLUE)
                    } else {
                        rgb(MacTheme::TEXT_SECONDARY)
                    })
                    .hover(|s| {
                        s.bg(rgb(MacTheme::SURFACE_HOVER))
                            .text_color(rgb(MacTheme::TEXT_PRIMARY))
                    })
                    .cursor_pointer()
                    .on_click(cx.listener(move |app, _, _, cx| {
                        app.tab_overflow_x = overflow_btn_x;
                        app.tab_overflow_menu_open = !app.tab_overflow_menu_open;
                        cx.notify();
                    }))
                    .child(overflow_sensor)
                    .child(format!("+{} more", overflow_count)),
            );
        }

        tabs_row = tabs_row.child(
            div()
                .id("topbar-new-tab-btn")
                .w(px(26.0))
                .h(px(26.0))
                .rounded_md()
                .flex()
                .items_center()
                .justify_center()
                .text_xs()
                .cursor_pointer()
                .text_color(rgb(MacTheme::TEXT_SECONDARY))
                .hover(|s| {
                    s.bg(rgb(MacTheme::SURFACE_HOVER))
                        .text_color(rgb(MacTheme::TEXT_PRIMARY))
                })
                .on_click(cx.listener(|app, _, window, cx| app.open_local_terminal(window, cx)))
                .child("+"),
        );

        let right_actions = div().flex().items_center().gap_2().child(
            div()
                .id("topbar-command-palette-btn")
                .px_2()
                .py_1()
                .rounded_md()
                .text_xs()
                .text_color(rgb(MacTheme::TEXT_SECONDARY))
                .cursor_pointer()
                .hover(|s| {
                    s.bg(rgb(MacTheme::SURFACE_HOVER))
                        .text_color(rgb(MacTheme::TEXT_PRIMARY))
                })
                .on_click(cx.listener(|app, _, window, cx| app.open_command_palette(window, cx)))
                .child(if cfg!(target_os = "macos") {
                    "⌘K"
                } else {
                    "Ctrl+K"
                }),
        );

        let client_controls = ui::window_chrome::render_client_window_controls(window, cx);

        div()
            .id("unified-topbar")
            .w_full()
            .h(px(48.0))
            .flex_shrink_0()
            .bg(rgb(MacTheme::TOOLBAR_BG))
            .border_b_1()
            .border_color(rgb(MacTheme::SEPARATOR))
            .flex()
            .items_center()
            .justify_between()
            .px_3()
            .child(
                div()
                    .flex()
                    .items_center()
                    .gap_2()
                    .h_full()
                    .flex_1()
                    .min_w_0()
                    .overflow_x_hidden()
                    .children(traffic_spacer)
                    .children(sidebar_toggle)
                    .child(ui::window_chrome::configure_topbar_drag(
                        branding, chrome, cx,
                    ))
                    .child(tabs_row)
                    .child(ui::window_chrome::configure_topbar_drag(
                        div().id("titlebar-drag-grip").h_full().flex_1(),
                        chrome,
                        cx,
                    )),
            )
            .child(
                div()
                    .flex()
                    .items_center()
                    .gap_3()
                    .flex_shrink_0()
                    .child(right_actions)
                    .when(self.active_terminal_tools_available(), |row| {
                        row.child(
                            shellumi_ui::components::button::AppButton::compact_toolbar(
                                "toggle-terminal-tools",
                                ui::icon::Icon::new(ui::icon::IconName::SplitView).size(14.0),
                                if self.terminal_tools_are_open() {
                                    "Hide terminal tools"
                                } else {
                                    "Show terminal tools"
                                },
                                shellumi_ui::components::button::ButtonVariant::Ghost,
                                self.terminal_tools_are_open(),
                            )
                            .tab_index(0)
                            .on_click(cx.listener(
                                |app, _, window, cx| {
                                    app.toggle_terminal_tools(window, cx);
                                },
                            )),
                        )
                    })
                    .children(self.render_remote_desktop_tools_toggle(cx))
                    .children(client_controls),
            )
    }

    fn render_quick_connect_field(&self, cx: &mut Context<Self>) -> gpui::Stateful<gpui::Div> {
        div()
            .id("hosts-quick-connect-field")
            .on_key_down(cx.listener(|app, event: &KeyDownEvent, window, cx| {
                match event.keystroke.key.as_str() {
                    "enter" => {
                        app.quick_connect(window, cx);
                        cx.stop_propagation();
                    }
                    "escape" => {
                        app.quick_connect_error = None;
                        app.quick_connect_popover_open = false;
                        window.focus(&app.focus);
                        cx.notify();
                        cx.stop_propagation();
                    }
                    _ => {}
                }
            }))
            .flex()
            .items_center()
            .gap_2()
            .w_full()
            .min_w_0()
            .h(px(32.0))
            .px_3()
            .rounded_lg()
            .bg(rgb(MacTheme::INPUT_BG))
            .border_1()
            .border_color(rgb(MacTheme::BORDER))
            .child(
                if let Some(icon_path) = resolve_icon_path("search", false, 48) {
                    div()
                        .w(px(18.0))
                        .h(px(18.0))
                        .child(gpui::img(icon_path).size_full())
                        .into_any_element()
                } else {
                    div()
                        .text_xs()
                        .text_color(rgb(MacTheme::TEXT_TERTIARY))
                        .child("🔍")
                        .into_any_element()
                },
            )
            .child(
                div()
                    .flex_1()
                    .min_w_0()
                    .h_full()
                    .flex()
                    .items_center()
                    .child(self.quick_connect_input.clone()),
            )
            .child(
                shellumi_ui::components::button::AppButton::compact_toolbar(
                    "hosts-quick-connect-submit",
                    ui::icon::Icon::new(ui::icon::IconName::Connect).size(16.0),
                    "Connect",
                    shellumi_ui::components::button::ButtonVariant::Primary,
                    false,
                )
                .tab_index(0)
                .on_click(cx.listener(|app, _, window, cx| app.quick_connect(window, cx))),
            )
    }

    fn render_vault_dropdown_overlay(
        &self,
        window: &Window,
        cx: &mut Context<Self>,
    ) -> Option<gpui::Stateful<gpui::Div>> {
        if !self.vault_dropdown_open {
            return None;
        }
        let trigger_bounds = self.vault_trigger_bounds?;
        Some(
            div()
                .id("vault-dropdown-backdrop")
                .absolute()
                .top_0()
                .left_0()
                .size_full()
                .bg(rgba(0x00000033))
                .on_click(cx.listener(|app, _, _, cx| {
                    app.vault_dropdown_open = false;
                    cx.notify();
                }))
                .child(shellumi_ui::motion::enter(
                    {
                        let local_vaults: Vec<_> = self
                            .available_vaults
                            .iter()
                            .filter(|v| !v.is_remote)
                            .cloned()
                            .collect();
                        let remote_vaults: Vec<_> = self
                            .available_vaults
                            .iter()
                            .filter(|v| v.is_remote)
                            .cloned()
                            .collect();

                        let win_size = window.bounds().size;
                        let placement = crate::ui::components::popover::place_popover_from_trigger(
                            trigger_bounds,
                            240.0,
                            320.0,
                            win_size.width.to_f64() as f32,
                            win_size.height.to_f64() as f32,
                            crate::ui::components::PopoverAnchor::BottomLeft,
                        );
                        let mut menu = div()
                            .id("vault-dropdown-menu")
                            .absolute()
                            .top(px(placement.top))
                            .left(px(placement.left))
                            .w(px(240.0))
                            .max_h(px(placement.max_height))
                            .overflow_y_scroll()
                            .rounded_lg()
                            .bg(rgb(MacTheme::SURFACE))
                            .border_1()
                            .border_color(rgb(MacTheme::BORDER))
                            .p_1p5()
                            .shadow_lg()
                            .flex()
                            .flex_col()
                            .gap_1()
                            .on_click(cx.listener(|_, _, _, cx| {
                                cx.stop_propagation();
                            }))
                            .child(
                                div()
                                    .px_2p5()
                                    .py_1()
                                    .text_xs()
                                    .text_color(rgb(MacTheme::TEXT_TERTIARY))
                                    .font_weight(FontWeight::BOLD)
                                    .child("LOCAL VAULTS"),
                            );

                        for v in local_vaults {
                            let is_active = v.id == self.active_vault_id;
                            let is_locked = v.is_locked;
                            let v_id = v.id.clone();
                            let v_name = v.name.clone();
                            let v_id_win = v.id.clone();
                            let v_name_win = v.name.clone();
                            menu = menu.child(
                                div()
                                    .id(gpui::SharedString::from(format!("vault-opt-{}", v.id)))
                                    .flex()
                                    .items_center()
                                    .justify_between()
                                    .px_2p5()
                                    .py_1p5()
                                    .rounded_md()
                                    .text_xs()
                                    .cursor_pointer()
                                    .bg(if is_active {
                                        rgb(MacTheme::SURFACE_ACTIVE)
                                    } else {
                                        rgba(0x00000000)
                                    })
                                    .text_color(rgb(MacTheme::TEXT_PRIMARY))
                                    .hover(|s| s.bg(rgb(MacTheme::SURFACE_HOVER)))
                                    .on_click(cx.listener(move |app, _, window, cx| {
                                        app.switch_vault(
                                            v_id.clone(),
                                            v_name.clone(),
                                            Some(window),
                                            cx,
                                        );
                                    }))
                                    .child(
                                        div()
                                            .flex()
                                            .items_center()
                                            .gap_1p5()
                                            .child(if is_locked { "🔒" } else { "💻" })
                                            .child(v.name)
                                            .children(if is_locked {
                                                Some(
                                                    div()
                                                        .text_xs()
                                                        .text_color(rgb(MacTheme::TEXT_TERTIARY))
                                                        .child("(Locked)"),
                                                )
                                            } else {
                                                None
                                            }),
                                    )
                                    .child(
                                        div()
                                            .flex()
                                            .items_center()
                                            .gap_1()
                                            .child(
                                                div()
                                                    .id(gpui::SharedString::from(format!(
                                                        "vault-win-{}",
                                                        v.id
                                                    )))
                                                    .px_1p5()
                                                    .py_0p5()
                                                    .rounded_md()
                                                    .text_color(rgb(MacTheme::TEXT_TERTIARY))
                                                    .hover(|s| {
                                                        s.bg(rgb(MacTheme::SURFACE_HOVER))
                                                            .text_color(rgb(MacTheme::TEXT_PRIMARY))
                                                    })
                                                    .on_click(cx.listener(move |app, _, _, cx| {
                                                        app.vault_dropdown_open = false;
                                                        app.open_vault_in_new_window(
                                                            v_id_win.clone(),
                                                            v_name_win.clone(),
                                                            cx,
                                                        );
                                                        cx.stop_propagation();
                                                    }))
                                                    .child("🗗"),
                                            )
                                            .child(if is_active { "✓" } else { "" }),
                                    ),
                            );
                        }

                        if !remote_vaults.is_empty() {
                            menu = menu
                                .child(div().h(px(1.0)).bg(rgb(MacTheme::SEPARATOR)).my_1())
                                .child(
                                    div()
                                        .px_2p5()
                                        .py_1()
                                        .text_xs()
                                        .text_color(rgb(MacTheme::TEXT_TERTIARY))
                                        .font_weight(FontWeight::BOLD)
                                        .child("REMOTE SERVER VAULTS"),
                                );

                            for v in remote_vaults {
                                let is_active = v.id == self.active_vault_id;
                                let is_locked = v.is_locked;
                                let v_id = v.id.clone();
                                let v_name = v.name.clone();
                                let v_id_win = v.id.clone();
                                let v_name_win = v.name.clone();
                                let url_hint = v.server_url.clone().unwrap_or_default();
                                menu = menu.child(
                                    div()
                                        .id(gpui::SharedString::from(format!("vault-opt-{}", v.id)))
                                        .flex()
                                        .items_center()
                                        .justify_between()
                                        .px_2p5()
                                        .py_1p5()
                                        .rounded_md()
                                        .text_xs()
                                        .cursor_pointer()
                                        .bg(if is_active {
                                            rgb(MacTheme::SURFACE_ACTIVE)
                                        } else {
                                            rgba(0x00000000)
                                        })
                                        .text_color(rgb(MacTheme::TEXT_PRIMARY))
                                        .hover(|s| s.bg(rgb(MacTheme::SURFACE_HOVER)))
                                        .on_click(cx.listener(move |app, _, window, cx| {
                                            app.switch_vault(
                                                v_id.clone(),
                                                v_name.clone(),
                                                Some(window),
                                                cx,
                                            );
                                        }))
                                        .child(
                                            div()
                                                .flex()
                                                .flex_col()
                                                .gap_0p5()
                                                .child(
                                                    div()
                                                        .flex()
                                                        .items_center()
                                                        .gap_1p5()
                                                        .child(if is_locked {
                                                            "🔒"
                                                        } else {
                                                            "☁️"
                                                        })
                                                        .child(v.name)
                                                        .children(if is_locked {
                                                            Some(
                                                                div()
                                                                    .text_xs()
                                                                    .text_color(rgb(
                                                                        MacTheme::TEXT_TERTIARY,
                                                                    ))
                                                                    .child("(Locked)"),
                                                            )
                                                        } else {
                                                            None
                                                        }),
                                                )
                                                .child(
                                                    div()
                                                        .text_xs()
                                                        .text_color(rgb(MacTheme::TEXT_TERTIARY))
                                                        .child(url_hint),
                                                ),
                                        )
                                        .child(
                                            div()
                                                .flex()
                                                .items_center()
                                                .gap_1()
                                                .child(
                                                    div()
                                                        .id(gpui::SharedString::from(format!(
                                                            "vault-win-{}",
                                                            v.id
                                                        )))
                                                        .px_1p5()
                                                        .py_0p5()
                                                        .rounded_md()
                                                        .text_color(rgb(MacTheme::TEXT_TERTIARY))
                                                        .hover(|s| {
                                                            s.bg(rgb(MacTheme::SURFACE_HOVER))
                                                                .text_color(rgb(
                                                                    MacTheme::TEXT_PRIMARY,
                                                                ))
                                                        })
                                                        .on_click(cx.listener(
                                                            move |app, _, _, cx| {
                                                                app.vault_dropdown_open = false;
                                                                app.open_vault_in_new_window(
                                                                    v_id_win.clone(),
                                                                    v_name_win.clone(),
                                                                    cx,
                                                                );
                                                                cx.stop_propagation();
                                                            },
                                                        ))
                                                        .child("🗗"),
                                                )
                                                .child(if is_active { "✓" } else { "" }),
                                        ),
                                );
                            }
                        }

                        menu.child(div().h(px(1.0)).bg(rgb(MacTheme::SEPARATOR)).my_1())
                            .child(
                                div()
                                    .id("vault-opt-new-window")
                                    .px_2p5()
                                    .py_2()
                                    .rounded_md()
                                    .text_xs()
                                    .cursor_pointer()
                                    .text_color(rgb(MacTheme::TEXT_PRIMARY))
                                    .hover(|s| s.bg(rgb(MacTheme::SURFACE_HOVER)))
                                    .on_click(cx.listener(|app, _, _, cx| {
                                        app.vault_dropdown_open = false;
                                        app.open_vault_in_new_window(
                                            app.active_vault_id.clone(),
                                            app.active_vault.clone(),
                                            cx,
                                        );
                                    }))
                                    .child("🗗 Open in New Window (Cmd+Shift+N)"),
                            )
                            .child(
                                div()
                                    .id("vault-opt-lock")
                                    .px_2p5()
                                    .py_2()
                                    .rounded_md()
                                    .text_xs()
                                    .cursor_pointer()
                                    .text_color(rgb(MacTheme::TEXT_SECONDARY))
                                    .hover(|s| s.bg(rgb(MacTheme::SURFACE_HOVER)))
                                    .on_click(cx.listener(|app, _, _, cx| {
                                        app.vault_dropdown_open = false;
                                        app.lock_active_vault(cx);
                                    }))
                                    .child("🔒 Lock Active Vault"),
                            )
                            .child(
                                div()
                                    .id("vault-opt-create")
                                    .px_2p5()
                                    .py_2()
                                    .rounded_md()
                                    .text_xs()
                                    .cursor_pointer()
                                    .text_color(rgb(MacTheme::ACCENT_BLUE))
                                    .hover(|s| s.bg(rgb(MacTheme::SURFACE_HOVER)))
                                    .on_click(cx.listener(|app, _, _, cx| {
                                        app.open_create_vault_modal(cx);
                                    }))
                                    .child("+ Connect Remote Server Vault…"),
                            )
                            .child(
                                div()
                                    .id("vault-opt-manage")
                                    .px_2p5()
                                    .py_2()
                                    .rounded_md()
                                    .text_xs()
                                    .cursor_pointer()
                                    .text_color(rgb(MacTheme::TEXT_SECONDARY))
                                    .hover(|s| s.bg(rgb(MacTheme::SURFACE_HOVER)))
                                    .on_click(cx.listener(|app, _, _, cx| {
                                        app.vault_dropdown_open = false;
                                        app.open_team_inspector_mode(
                                            None,
                                            crate::ui::inspector::InspectorMode::View,
                                            cx,
                                        );
                                    }))
                                    .child("👥 Manage Team Vaults…"),
                            )
                    },
                    "vault-picker-entrance",
                    self.desktop.preferences.animations_enabled,
                    shellumi_ui::motion::Entrance::Popover,
                )),
        )
    }

    pub(crate) fn render_tab_overflow_popover(
        &self,
        window: &Window,
        cx: &mut Context<Self>,
    ) -> Option<gpui::Stateful<gpui::Div>> {
        if !self.tab_overflow_menu_open {
            return None;
        }

        let trigger_bounds = self.tab_overflow_trigger_bounds?;
        let win_size = window.bounds().size;
        let placement = crate::ui::components::popover::place_popover_from_trigger(
            trigger_bounds,
            280.0,
            320.0,
            win_size.width.to_f64() as f32,
            win_size.height.to_f64() as f32,
            crate::ui::components::PopoverAnchor::BottomRight,
        );

        let mut list = div()
            .id("tab-overflow-popover")
            .absolute()
            .top(px(placement.top))
            .left(px(placement.left))
            .w(px(280.0))
            .max_h(px(placement.max_height.min(320.0)))
            .overflow_y_scroll()
            .bg(rgb(MacTheme::SURFACE))
            .border_1()
            .border_color(rgb(MacTheme::BORDER))
            .rounded_md()
            .shadow_lg()
            .p_1p5()
            .flex()
            .flex_col()
            .gap_1()
            .on_click(cx.listener(|_, _, _, cx| {
                cx.stop_propagation();
            }));

        list = list.child(
            div()
                .px_2()
                .py_1()
                .text_xs()
                .font_weight(FontWeight::BOLD)
                .text_color(rgb(MacTheme::TEXT_SECONDARY))
                .child("Active Sessions"),
        );

        for (idx, tab) in self.tabs.iter().enumerate() {
            let is_active = self.active_tab_idx == Some(idx) && self.page.is_none();
            let tab_id = tab.id;
            let tab_name = tab.name.clone();

            let item = div()
                .id(("overflow-tab-item", idx))
                .px_2()
                .py_1p5()
                .rounded_sm()
                .flex()
                .items_center()
                .justify_between()
                .cursor_pointer()
                .bg(if is_active {
                    rgb(MacTheme::SURFACE_ACTIVE)
                } else {
                    rgb(MacTheme::SURFACE)
                })
                .text_color(if is_active {
                    rgb(MacTheme::ACCENT_BLUE)
                } else {
                    rgb(MacTheme::TEXT_PRIMARY)
                })
                .hover(|s| s.bg(rgb(MacTheme::SURFACE_HOVER)))
                .on_click(cx.listener(move |app, _, window, cx| {
                    app.page = None;
                    app.select_tab(Some(idx), window, cx);
                    app.tab_overflow_menu_open = false;
                    cx.notify();
                }))
                .child(
                    div()
                        .flex()
                        .items_center()
                        .gap_2()
                        .min_w_0()
                        .flex_1()
                        .child(div().text_xs().child(if is_active { "●" } else { "○" }))
                        .child(div().text_xs().truncate().child(tab_name)),
                )
                .child(
                    div()
                        .id(("overflow-tab-close", tab_id as usize))
                        .px_1p5()
                        .text_xs()
                        .text_color(rgb(MacTheme::TEXT_SECONDARY))
                        .hover(|s| s.text_color(rgb(MacTheme::DANGER)))
                        .on_click(cx.listener(move |app, _, window, cx| {
                            app.close_tab(tab_id, window, cx);
                            cx.stop_propagation();
                        }))
                        .child("✕"),
                );

            list = list.child(item);
        }

        Some(
            div()
                .id("tab-overflow-backdrop")
                .absolute()
                .top_0()
                .left_0()
                .size_full()
                .bg(rgba(0x00000033))
                .on_click(cx.listener(|app, _, _, cx| {
                    app.tab_overflow_menu_open = false;
                    cx.notify();
                }))
                .child(shellumi_ui::motion::enter(
                    list,
                    "tab-overflow-entrance",
                    self.desktop.preferences.animations_enabled,
                    shellumi_ui::motion::Entrance::Popover,
                )),
        )
    }
}

#[cfg(feature = "remote-desktop-harness")]
#[doc(hidden)]
pub mod remote_desktop_harness;

pub fn run_app() {
    if std::env::args().nth(1).as_deref() == Some(shellumi_core::tunnel_runtime::WORKER_FLAG) {
        std::process::exit(shellumi_core::tunnel_runtime::worker_main());
    }
    if let Some(exit_code) = migration_worker::maybe_run_migration_worker() {
        std::process::exit(exit_code);
    }
    let askpass_mode = std::env::var("SHELLUMI_ASKPASS_MODE").as_deref() == Ok("1");
    let mut log_level = if askpass_mode {
        app_log_level::AppLogLevel::default()
    } else {
        app_log_level::AppLogLevel::load()
    };
    let mut logging = shellumi_core::logging::LoggingConfig::for_app();
    log_level.configure(&mut logging);
    if askpass_mode {
        // OpenSSH treats the helper's streams as a credential protocol. Keep
        // structured diagnostics in the native log even with verbose filters.
        logging.enable_stderr = false;
        logging.category = "askpass".into();
    }
    let installed = if askpass_mode {
        shellumi_core::logging::init_logging(&logging).map(|()| None)
    } else {
        shellumi_core::logging::init_desktop_logging(&logging)
    };
    match installed {
        Ok(handle) => log_level.set_live_filter(handle),
        Err(e) => {
            if askpass_mode {
                std::process::exit(1);
            }
            eprintln!("Warning: Failed to initialize application logging: {e}");
        }
    }
    log_level.log_startup_warning();
    tracing::info!(
        version = env!("CARGO_PKG_VERSION"),
        git_sha = option_env!("SHELLUMI_GIT_SHA").unwrap_or("unknown"),
        os = std::env::consts::OS,
        arch = std::env::consts::ARCH,
        "Shellumi desktop application started"
    );

    if askpass_mode {
        tracing::debug!("Running OpenSSH credential helper");
        std::process::exit(askpass::run());
    }

    shellumi_rdp::ensure_crypto_provider_installed();

    tracing::info!(
        version = env!("CARGO_PKG_VERSION"),
        os = std::env::consts::OS,
        arch = std::env::consts::ARCH,
        "Shellumi desktop application started"
    );

    let args: Vec<String> = std::env::args().skip(1).collect();
    let mut force_wizard = false;
    let mut custom_hosts = None;
    let mut arg_error = false;

    let mut iter = args.into_iter();
    while let Some(arg) = iter.next() {
        match arg.as_str() {
            "--setup-wizard" | "--setup" => {
                force_wizard = true;
            }
            "--hosts" => {
                if let Some(path) = iter.next() {
                    if !path.is_empty() && path != ":memory:" {
                        custom_hosts = Some(path);
                    } else {
                        arg_error = true;
                    }
                } else {
                    arg_error = true;
                }
            }
            _ => {
                arg_error = true;
            }
        }
    }

    if arg_error {
        tracing::error!("Invalid command-line arguments");
        eprintln!("Usage: shellumi-app [--setup-wizard] [--hosts <database-path>]");
        std::process::exit(2);
    }

    let (mut database, create_parent, mut startup_error) = if let Some(path) = custom_hosts {
        (Some(path), false, None)
    } else {
        match data_path::default_data_file().and_then(|path| {
            path.to_str()
                .map(str::to_owned)
                .ok_or_else(|| "The Shellumi data path is not valid UTF-8.".to_owned())
        }) {
            Ok(path) => (Some(path), true, None),
            Err(error) => (None, false, Some(error)),
        }
    };

    let mut pending_rotation_recoveries = Vec::new();
    if let Some(path) = database.clone() {
        let cred_store = shellumi_core::default_credential_store();
        let rotation_res = tokio::runtime::Builder::new_current_thread()
            .build()
            .map_err(|e| e.to_string())
            .and_then(|rt| {
                rt.block_on(vault_rotation::reconcile_pending_rotations_at_startup(
                    std::path::Path::new(&path),
                    cred_store.as_ref(),
                ))
            });
        match rotation_res {
            Ok(recoveries) => {
                if let Some(default_rec) = recoveries.iter().find(|r| {
                    r.vault_id == shellumi_storage::LEGACY_LOCAL_VAULT_ID && r.is_corrupted
                }) {
                    startup_error = Some(default_rec.reason.clone());
                    database = None;
                }
                pending_rotation_recoveries = recoveries;
            }
            Err(error) => {
                startup_error = Some(error);
                database = None;
            }
        }
        if database.is_some() {
            if let Err(error) =
                data_path::detect_and_recover_interrupted_quarantine(std::path::Path::new(&path))
            {
                startup_error = Some(error);
                database = None;
            }
        }
    }
    let should_run_wizard = force_wizard || {
        if let Some(ref db_path) = database {
            let base_dir = data_path::resolve_root_dir(std::path::Path::new(db_path));
            let (_, resolution) =
                actions::setup_wizard_controller::inspect_onboarding(&base_dir, false);
            !matches!(
                resolution.route,
                shellumi_core::onboarding::OnboardingRoute::ExistingVault
            ) || resolution.reconcile_checkpoint
                || resolution.needs_recovery_confirmation
        } else {
            false
        }
    };
    if let Some(ref err) = startup_error {
        tracing::error!(error = %err, "Data path initialization failed");
    }
    app_appearance::load(database.as_deref());
    system_tray::with_native_reopen(Application::new())
        .with_assets(crate::ui::icon::ShellumiAssetSource::new())
        .run(move |cx: &mut App| {
            system_tray::initialize(database.as_deref(), cx);
            cx.set_global(log_level);
            terminal_fonts::register(cx);
            cx.on_action(|_: &Quit, cx: &mut App| {
                cx.defer(system_tray::request_quit);
            });
            cx.on_action(|_: &HideApp, cx: &mut App| {
                cx.hide();
            });
            cx.on_action(|_: &HideOthersApp, cx: &mut App| {
                cx.hide_other_apps();
            });
            cx.on_action(|_: &ShowAllApp, cx: &mut App| {
                cx.unhide_other_apps();
            });

            #[cfg(target_os = "macos")]
            cx.set_menus(vec![
                Menu {
                    name: "Shellumi".into(),
                    items: vec![
                        MenuItem::action("About Shellumi", AboutApp),
                        MenuItem::separator(),
                        MenuItem::action("Vaults", OpenVaultsMenu),
                        MenuItem::action("Setup Wizard…", RunSetupWizard),
                        MenuItem::action("SFTP", OpenSftpMenu),
                        MenuItem::action("Settings…", OpenSettingsMenu),
                        MenuItem::separator(),
                        MenuItem::os_submenu("Services", SystemMenuType::Services),
                        MenuItem::separator(),
                        MenuItem::action("Hide Shellumi", HideApp),
                        MenuItem::action("Hide Others", HideOthersApp),
                        MenuItem::action("Show All", ShowAllApp),
                        MenuItem::separator(),
                        MenuItem::action("Quit Shellumi", Quit),
                    ],
                },
                Menu {
                    name: "Edit".into(),
                    items: vec![
                        MenuItem::os_action("Undo", UndoAction, OsAction::Undo),
                        MenuItem::os_action("Redo", RedoAction, OsAction::Redo),
                        MenuItem::separator(),
                        MenuItem::os_action("Cut", CutAction, OsAction::Cut),
                        MenuItem::os_action("Copy", CopyAction, OsAction::Copy),
                        MenuItem::os_action("Paste", PasteAction, OsAction::Paste),
                        MenuItem::os_action("Select All", SelectAllAction, OsAction::SelectAll),
                    ],
                },
                Menu {
                    name: "Window".into(),
                    items: vec![
                        MenuItem::action("Minimize", MinimizeWindow),
                        MenuItem::action("Zoom", ZoomWindow),
                        MenuItem::separator(),
                        MenuItem::action("Bring All to Front", BringAllToFront),
                    ],
                },
                Menu {
                    name: "Help".into(),
                    items: vec![
                        MenuItem::action("Keyboard Shortcuts", OpenShortcutsHelp),
                        MenuItem::separator(),
                        MenuItem::action("Run Setup Wizard…", RunSetupWizard),
                    ],
                },
            ]);

            text_input::bind_keys(cx);
            #[cfg(target_os = "macos")]
            cx.bind_keys([
                KeyBinding::new("cmd-q", Quit, None),
                KeyBinding::new("cmd-h", HideApp, None),
                KeyBinding::new("alt-cmd-h", HideOthersApp, None),
                KeyBinding::new("cmd-m", MinimizeWindow, None),
                KeyBinding::new("cmd-k", ToggleCommandPalette, None),
                KeyBinding::new("cmd-r", RefreshHosts, None),
                KeyBinding::new("cmd-t", NewTab, None),
                KeyBinding::new("cmd-l", OpenLocalTerminal, None),
                KeyBinding::new("cmd-w", CloseTab, None),
                KeyBinding::new("cmd-shift-]", NextTab, None),
                KeyBinding::new("ctrl-tab", NextTab, None),
                KeyBinding::new("cmd-shift-[", PrevTab, None),
                KeyBinding::new("ctrl-shift-tab", PrevTab, None),
                KeyBinding::new("cmd-1", SelectTab1, None),
                KeyBinding::new("cmd-2", SelectTab2, None),
                KeyBinding::new("cmd-3", SelectTab3, None),
                KeyBinding::new("cmd-4", SelectTab4, None),
                KeyBinding::new("cmd-5", SelectTab5, None),
                KeyBinding::new("cmd-6", SelectTab6, None),
                KeyBinding::new("cmd-7", SelectTab7, None),
                KeyBinding::new("cmd-8", SelectTab8, None),
                KeyBinding::new("cmd-9", SelectTab9, None),
                KeyBinding::new("cmd-d", SplitVertical, None),
                KeyBinding::new("cmd-shift-d", SplitHorizontal, None),
                KeyBinding::new("cmd-]", FocusNextPane, None),
                KeyBinding::new("cmd-[", FocusPrevPane, None),
                KeyBinding::new("cmd-shift-w", ClosePane, None),
                KeyBinding::new("cmd-shift-m", ToggleFocusMode, None),
                KeyBinding::new("cmd-b", ToggleBroadcast, None),
                KeyBinding::new("cmd-shift-b", ToggleBroadcast, None),
                KeyBinding::new("cmd-.", ToggleSnippets, None),
                KeyBinding::new("cmd-f", FindInTerminal, None),
                KeyBinding::new("cmd-=", ZoomIn, None),
                KeyBinding::new("cmd-+", ZoomIn, None),
                KeyBinding::new("cmd--", ZoomOut, None),
                KeyBinding::new("cmd-0", ResetZoom, None),
                KeyBinding::new("cmd-o", QuickConnect, None),
                KeyBinding::new("cmd-n", NewHost, None),
                KeyBinding::new("cmd-shift-r", ReconnectSession, None),
                KeyBinding::new("cmd-\\", ToggleSidebar, None),
                KeyBinding::new("cmd-shift-\\", ToggleSidebarCollapse, None),
                KeyBinding::new("cmd-,", OpenSettings, None),
                KeyBinding::new("cmd-shift-h", GoToHosts, None),
                KeyBinding::new("cmd-shift-o", GoToOverview, None),
                KeyBinding::new("cmd-shift-k", GoToWorkspaces, None),
                KeyBinding::new("cmd-shift-u", GoToSftp, None),
                KeyBinding::new("cmd-shift-y", GoToKeychain, None),
                KeyBinding::new("cmd-shift-p", GoToPortForwarding, None),
                KeyBinding::new("cmd-shift-n", OpenVaultInNewWindow, None),
            ]);

            #[cfg(not(target_os = "macos"))]
            cx.bind_keys([
                KeyBinding::new("ctrl-q", Quit, None),
                KeyBinding::new("ctrl-k", ToggleCommandPalette, Some("!TerminalPane")),
                KeyBinding::new("ctrl-shift-k", ToggleCommandPalette, Some("TerminalPane")),
                KeyBinding::new("ctrl-r", RefreshHosts, Some("!TerminalPane")),
                KeyBinding::new("ctrl-t", NewTab, Some("!TerminalPane")),
                KeyBinding::new("ctrl-shift-t", NewTab, Some("TerminalPane")),
                KeyBinding::new("ctrl-l", OpenLocalTerminal, Some("!TerminalPane")),
                KeyBinding::new("ctrl-shift-l", OpenLocalTerminal, Some("TerminalPane")),
                KeyBinding::new("ctrl-w", CloseTab, Some("!TerminalPane")),
                KeyBinding::new("ctrl-tab", NextTab, None),
                KeyBinding::new("ctrl-pagedown", NextTab, None),
                KeyBinding::new("ctrl-shift-tab", PrevTab, None),
                KeyBinding::new("ctrl-pageup", PrevTab, None),
                KeyBinding::new("ctrl-1", SelectTab1, Some("!TerminalPane")),
                KeyBinding::new("ctrl-2", SelectTab2, Some("!TerminalPane")),
                KeyBinding::new("ctrl-3", SelectTab3, Some("!TerminalPane")),
                KeyBinding::new("ctrl-4", SelectTab4, Some("!TerminalPane")),
                KeyBinding::new("ctrl-5", SelectTab5, Some("!TerminalPane")),
                KeyBinding::new("ctrl-6", SelectTab6, Some("!TerminalPane")),
                KeyBinding::new("ctrl-7", SelectTab7, Some("!TerminalPane")),
                KeyBinding::new("ctrl-8", SelectTab8, Some("!TerminalPane")),
                KeyBinding::new("ctrl-9", SelectTab9, Some("!TerminalPane")),
                KeyBinding::new("ctrl-shift-e", SplitVertical, None),
                KeyBinding::new("ctrl-shift-o", SplitHorizontal, None),
                KeyBinding::new("alt-right", FocusNextPane, None),
                KeyBinding::new("alt-left", FocusPrevPane, None),
                KeyBinding::new("ctrl-shift-w", ClosePane, None),
                KeyBinding::new("ctrl-alt-m", ToggleFocusMode, None),
                KeyBinding::new("ctrl-alt-b", ToggleBroadcast, None),
                KeyBinding::new("ctrl-.", ToggleSnippets, None),
                KeyBinding::new("ctrl-f", FindInTerminal, Some("!TerminalPane")),
                KeyBinding::new("ctrl-shift-f", FindInTerminal, Some("TerminalPane")),
                KeyBinding::new("ctrl-=", ZoomIn, None),
                KeyBinding::new("ctrl-+", ZoomIn, None),
                KeyBinding::new("ctrl--", ZoomOut, None),
                KeyBinding::new("ctrl-0", ResetZoom, None),
                KeyBinding::new("ctrl-o", QuickConnect, Some("!TerminalPane")),
                KeyBinding::new("ctrl-n", NewHost, Some("!TerminalPane")),
                KeyBinding::new("ctrl-shift-r", ReconnectSession, None),
                KeyBinding::new("ctrl-\\", ToggleSidebar, None),
                KeyBinding::new("ctrl-shift-\\", ToggleSidebarCollapse, None),
                KeyBinding::new("ctrl-,", OpenSettings, None),
                KeyBinding::new("ctrl-shift-h", GoToHosts, None),
                KeyBinding::new("ctrl-shift-o", GoToOverview, None),
                KeyBinding::new("ctrl-shift-k", GoToWorkspaces, None),
                KeyBinding::new("ctrl-shift-u", GoToSftp, None),
                KeyBinding::new("ctrl-shift-y", GoToKeychain, None),
                KeyBinding::new("ctrl-shift-p", GoToPortForwarding, None),
                KeyBinding::new("ctrl-shift-n", OpenVaultInNewWindow, None),
            ]);
            let open_main_window =
                move |database: Option<String>,
                      startup_error: Option<String>,
                      pending_rotation_recoveries: Vec<
                    crate::vault_rotation::PendingRotationRecovery,
                >,
                      create_parent: bool,
                      vault_keys: std::collections::HashMap<String, shellumi_core::VaultKey>,
                      startup_ready_tx: Option<async_channel::Sender<Result<(), String>>>,
                      cx: &mut App|
                      -> Result<gpui::WindowHandle<Shellumi>, String> {
                    tracing::info!(
                        has_database = database.is_some(),
                        has_startup_error = startup_error.is_some(),
                        in_memory_vault_keys = vault_keys.len(),
                        "Opening main Shellumi window"
                    );
                    let bounds = Bounds::centered(None, size(px(1440.0), px(900.0)), cx);
                    cx.open_window(
                        ui::window_chrome::shellumi_window_options("Shellumi — Personal", bounds),
                        |window, cx| {
                            let view = cx.new(|cx| Shellumi::new(database, window, cx));
                            view.update(cx, |app, cx| {
                                app.pending_rotation_recoveries =
                                    pending_rotation_recoveries.clone();
                                for (k, v) in vault_keys {
                                    app.active_vault_keys.insert(k, v);
                                }
                                if let Some(error) = startup_error {
                                    tracing::error!(error = %error, "Main window opened with startup error");
                                    app.hosts = HostState::Error(error.clone());
                                    if let Some(tx) = startup_ready_tx {
                                        let _ = tx.try_send(Err(error));
                                    }
                                    cx.notify();
                                } else {
                                    app.desktop.whats_new_existing_install = Some(!should_run_wizard);
                                    app.startup_ready_tx = startup_ready_tx;
                                    app.start_storage(create_parent, cx);
                                }
                            });
                            view
                        },
                    )
                    .map_err(|err| format!("Failed to open main Shellumi window: {err}"))
                };

            if should_run_wizard && startup_error.is_none() {
                let wizard_base_dir = database
                    .as_deref()
                    .map(|s| data_path::resolve_root_dir(std::path::Path::new(s)))
                    .unwrap_or_else(|| {
                        data_path::default_data_dir()
                            .unwrap_or_else(|_| std::path::PathBuf::from("."))
                    });
                let db_for_main = database.clone();
                let err_for_main = startup_error.clone();
                let rot_for_main = pending_rotation_recoveries.clone();
                let wizard_handle_cell = std::sync::Arc::new(std::sync::Mutex::new(
                    None::<gpui::WindowHandle<ui::setup_wizard_window::SetupWizardView>>,
                ));
                let wizard_handle_for_cb = wizard_handle_cell.clone();
                let active_attempt_id = std::sync::Arc::new(std::sync::atomic::AtomicU64::new(0));
                let pending_main_window = std::sync::Arc::new(std::sync::Mutex::new(
                    None::<gpui::WindowHandle<Shellumi>>,
                ));

                let handle = ui::setup_wizard_window::SetupWizardView::open_window(
                    wizard_base_dir,
                    database.clone(),
                    force_wizard,
                    Some(std::sync::Arc::new(move |keys, attempt_id, cx| {
                        let db_for_main = db_for_main.clone();
                        let err_for_main = err_for_main.clone();
                        let rot_for_main = rot_for_main.clone();
                        let wizard_handle_for_cb = wizard_handle_for_cb.clone();
                        let active_attempt_id = active_attempt_id.clone();
                        let pending_main_window = pending_main_window.clone();

                        active_attempt_id.store(attempt_id, std::sync::atomic::Ordering::SeqCst);

                        cx.defer(move |cx| {
                            // Close any existing pending main window from an earlier failed attempt
                            if let Ok(mut guard) = pending_main_window.lock() {
                                if let Some(old_wh) = guard.take() {
                                    let _: Result<(), _> = old_wh.update(cx, |_, window, _| {
                                        window.remove_window();
                                    });
                                }
                            }

                            tracing::info!(attempt_id, "MAIN_WINDOW_CREATION_STARTED");
                            let (ready_tx, ready_rx) =
                                async_channel::bounded::<Result<(), String>>(1);

                            // Schedule timeout watchdog for readiness channel (15s deadline)
                            let timeout_tx = ready_tx.clone();
                            let _ = std::thread::Builder::new()
                                .name("launch-timeout-watchdog".into())
                                .spawn(move || {
                                    std::thread::sleep(std::time::Duration::from_secs(15));
                                    let _ = timeout_tx.try_send(Err(
                                        "Storage initialization timed out (15s)".to_string(),
                                    ));
                                });

                            match open_main_window(
                                db_for_main,
                                err_for_main,
                                rot_for_main,
                                create_parent,
                                keys,
                                Some(ready_tx),
                                cx,
                            ) {
                                Ok(main_handle) => {
                                    tracing::info!(attempt_id, "MAIN_WINDOW_CREATED");
                                    if let Ok(mut guard) = pending_main_window.lock() {
                                        *guard = Some(main_handle);
                                    }
                                    let active_attempt_id = active_attempt_id.clone();
                                    let pending_main_window = pending_main_window.clone();
                                    let wizard_handle_for_cb = wizard_handle_for_cb.clone();

                                    cx.spawn(async move |cx| {
                                        let outcome = ready_rx.recv().await;
                                        let _ = cx.update(|cx| {
                                            if active_attempt_id
                                                .load(std::sync::atomic::Ordering::SeqCst)
                                                != attempt_id
                                            {
                                                tracing::warn!(
                                                    attempt_id,
                                                    "Discarded outcome from stale launch attempt"
                                                );
                                                return;
                                            }
                                            match outcome {
                                                Ok(Ok(())) => {
                                                    tracing::info!(
                                                        attempt_id,
                                                        "MAIN_STORAGE_INITIALIZATION_COMPLETED"
                                                    );
                                                    tracing::info!(attempt_id, "MAIN_VIEW_READY");
                                                    let _: Result<(), _> =
                                                        main_handle.update(cx, |_, window, _| {
                                                            window.activate_window();
                                                        });
                                                    if let Ok(mut guard) =
                                                        wizard_handle_for_cb.lock()
                                                    {
                                                        if let Some(wh) = guard.take() {
                                                            let _: Result<(), _> =
                                                                wh.update(cx, |_, window, _| {
                                                                    window.remove_window();
                                                                });
                                                        }
                                                    }
                                                    tracing::info!(
                                                        attempt_id,
                                                        "WIZARD_WINDOW_CLOSED"
                                                    );
                                                }
                                                Ok(Err(err)) => {
                                                    let stage = if err.contains("timed out") {
                                                        shellumi_core::onboarding::LaunchStage::Timeout
                                                    } else {
                                                        shellumi_core::onboarding::LaunchStage::StorageInitialization
                                                    };
                                                    tracing::error!(
                                                        attempt_id,
                                                        stage = ?stage,
                                                        error = %err,
                                                        "MAIN_LAUNCH_FAILED"
                                                    );
                                                    if let Ok(mut guard) =
                                                        pending_main_window.lock()
                                                    {
                                                        if let Some(wh) = guard.take() {
                                                            let _: Result<(), _> =
                                                                wh.update(cx, |_, window, _| {
                                                                    window.remove_window();
                                                                });
                                                        }
                                                    }
                                                    if let Ok(guard) = wizard_handle_for_cb.lock() {
                                                        if let Some(wh) = guard.as_ref() {
                                                            let _: Result<(), _> = wh.update(
                                                                cx,
                                                                |view, _, cx| {
                                                                    view.set_launch_error(
                                                                        stage, &err, cx,
                                                                    );
                                                                },
                                                            );
                                                        }
                                                    }
                                                }
                                                Err(_) => {
                                                    tracing::error!(
                                                        attempt_id,
                                                        "MAIN_LAUNCH_FAILED: readiness channel dropped"
                                                    );
                                                    if let Ok(mut guard) =
                                                        pending_main_window.lock()
                                                    {
                                                        if let Some(wh) = guard.take() {
                                                            let _: Result<(), _> =
                                                                wh.update(cx, |_, window, _| {
                                                                    window.remove_window();
                                                                });
                                                        }
                                                    }
                                                    if let Ok(guard) = wizard_handle_for_cb.lock() {
                                                        if let Some(wh) = guard.as_ref() {
                                                            let _: Result<(), _> = wh.update(
                                                                cx,
                                                                |view, _, cx| {
                                                                    view.set_launch_error(
                                                                        shellumi_core::onboarding::LaunchStage::StorageInitialization,
                                                                        "Main window readiness channel dropped unexpectedly",
                                                                        cx,
                                                                    );
                                                                },
                                                            );
                                                        }
                                                    }
                                                }
                                            }
                                        });
                                    })
                                    .detach();
                                }
                                Err(err) => {
                                    tracing::error!(
                                        attempt_id,
                                        error = %err,
                                        "MAIN_LAUNCH_FAILED: window creation failed"
                                    );
                                    if let Ok(guard) = wizard_handle_for_cb.lock() {
                                        if let Some(wh) = guard.as_ref() {
                                            let _: Result<(), _> = wh.update(cx, |view, _, cx| {
                                                view.set_launch_error(
                                                    shellumi_core::onboarding::LaunchStage::WindowCreation,
                                                    &err,
                                                    cx,
                                                );
                                            });
                                        }
                                    }
                                }
                            }
                        });
                    })),
                    cx,
                );
                if let Ok(mut guard) = wizard_handle_cell.lock() {
                    *guard = handle;
                };
            } else if let Err(err) = open_main_window(
                database,
                startup_error,
                pending_rotation_recoveries,
                create_parent,
                Default::default(),
                None,
                cx,
            ) {
                tracing::error!(error = %err, "Failed to open main Shellumi window on startup");
            }
            cx.activate(true);
        });
}

#[cfg(test)]
mod tests;
