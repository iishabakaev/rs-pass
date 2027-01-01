//! Read-only counters for a vault's current devices; no operator or account access.

use axum::extract::{Path, State};
use rs_pass_sync_proto::server::{ErrorCode, VaultUsage};

use crate::app::App;
use crate::join::vault_id;
use crate::reply::{ApiError, ApiResult, Cbor};
use crate::session::Auth;

pub(crate) async fn get(
    State(app): State<App>,
    auth: Auth,
    Path(vault): Path<String>,
) -> ApiResult<Cbor<VaultUsage>> {
    let vault = vault_id(&vault)?;
    auth.require_vault(vault)?
        .require_current_reader(&app)
        .await?;
    let stored = app
        .store
        .usage(vault)
        .await?
        .ok_or(ApiError::new(ErrorCode::NotFound))?;
    let device_limit = app
        .store
        .device_limit()
        .await?
        .unwrap_or(app.config.max_devices_per_vault);
    let quota_bytes = match stored.quota_bytes {
        Some(quota) => quota,
        None => app
            .store
            .storage_default()
            .await?
            .unwrap_or(app.config.vault_quota_bytes),
    };
    Ok(Cbor(VaultUsage {
        stored_bytes: stored.bytes,
        quota_bytes,
        device_count: stored.devices,
        device_limit: u64::from(device_limit),
    }))
}
