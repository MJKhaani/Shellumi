//! Application actions, grouped by feature.
use super::*;

mod batch;
mod diagnostics;
pub(crate) mod drive_auto;
mod groups;
mod hosts;
mod identities;
mod infrastructure;
mod invitations;
mod legacy_sftp;
mod member_keys;
mod mobile;
mod palette;
pub(crate) mod recordings;
mod remote_desktop;
mod server_sync;
pub(crate) mod shared_editor;
mod shell_integration;
mod shortcuts;
mod snippets;
mod storage;
mod sync;
mod team;
pub(crate) mod terminal;
mod terminal_input;
mod tunnels;
mod vault_creation;
mod vault_lock;
pub(crate) mod workspaces;

pub(crate) mod setup_wizard;
pub(crate) mod setup_wizard_controller;

pub(crate) use server_sync::VaultContextSummary;
