//! Server usage is read independently of sync, outside the account lock.

use rs_pass_diagnostics::Step;
use rs_pass_model::VaultId;
use rs_pass_sync_proto::server::VaultUsage;
use serde::Serialize;
use specta::Type;
use specta_typescript::Number;
use tauri::AppHandle;

use crate::commands::blocking;
use crate::error::{CommandResult, command};
use crate::item_view::parse_vault_id;
use crate::state::Session;

/// Server counters for display; JavaScript may round above its safe integer range.
#[derive(Debug, Serialize, Type)]
pub struct SyncUsage {
    #[specta(type = Number)]
    pub stored_bytes: u64,
    #[specta(type = Number)]
    pub quota_bytes: u64,
    #[specta(type = Number)]
    pub device_count: u64,
    #[specta(type = Number)]
    pub device_limit: u64,
}

impl From<VaultUsage> for SyncUsage {
    fn from(usage: VaultUsage) -> Self {
        Self {
            stored_bytes: usage.stored_bytes,
            quota_bytes: usage.quota_bytes,
            device_count: usage.device_count,
            device_limit: usage.device_limit,
        }
    }
}

/// `null`: no server is attached, or the server does not support usage reporting.
#[tauri::command]
#[specta::specta]
pub async fn sync_usage(app: AppHandle, vault: String) -> CommandResult<Option<SyncUsage>> {
    command(Step::Sync, async {
        let vault = parse_vault_id(&vault)?;
        blocking(app, move |s| usage(s, vault)).await
    })
    .await
}

fn usage(s: &Session, vault: VaultId) -> CommandResult<Option<SyncUsage>> {
    let transport = s.with_vault_id(vault, |v| Ok(v.sync_server_transport()?))?;
    // Authentication and blocking HTTP run after `with_vault_id` releases the account lock.
    transport.map_or(Ok(None), |transport| Ok(transport.usage()?.map(Into::into)))
}

#[cfg(test)]
mod tests;
