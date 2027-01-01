//! Devices that sync a vault, and revoking one (`docs/product/sync.md` § Devices).

use rs_pass_diagnostics::Step;
use rs_pass_model::{DeviceId, VaultId};
use secrecy::SecretString;
use serde::Serialize;
use specta::Type;
use tauri::AppHandle;

use super::sync_once;
use crate::commands::blocking;
use crate::error::{CommandResult, ErrorCode, command};
use crate::item_view::{iso, parse_vault_id};
use crate::state::Session;

#[derive(Debug, Serialize, Type)]
pub struct SyncDevice {
    pub id: String,
    pub name: Option<String>,
    pub platform: Option<String>,
    pub added: String,
    pub last_seen: Option<String>,
    pub current: bool,
    /// Its later changes are refused by every device.
    pub revoked: bool,
}

#[tauri::command]
#[specta::specta]
pub async fn sync_devices(app: AppHandle, vault: String) -> CommandResult<Vec<SyncDevice>> {
    command(Step::Sync, async {
        let vault = parse_vault_id(&vault)?;
        blocking(app, move |s| devices(s, vault)).await
    })
    .await
}

/// Revokes another device of a vault that is not shared, after the master password: its later
/// changes are refused and the vault keys rotate. The attached folder or server must answer
/// first (nothing changes otherwise); published right after, else by the next sync. The device
/// keeps its local copy.
#[tauri::command]
#[specta::specta]
pub async fn sync_revoke(
    app: AppHandle,
    vault: String,
    device: String,
    master_password: String,
) -> CommandResult<Vec<SyncDevice>> {
    command(Step::Sync, async {
        let vault = parse_vault_id(&vault)?;
        let device: DeviceId = device.parse().map_err(|_| ErrorCode::InvalidInput)?;
        let master = SecretString::from(master_password);
        blocking(app, move |s| revoke(s, vault, device, &master)).await
    })
    .await
}

pub(crate) fn revoke(
    s: &Session,
    vault: VaultId,
    device: DeviceId,
    master: &SecretString,
) -> CommandResult<Vec<SyncDevice>> {
    s.verify_password(master)?;
    {
        // No sync round of the vault runs in between; the join file is read without the vault.
        let round = s.sync.round(vault);
        let _round = crate::sync::guard(&round);
        let generation = s.generation();
        let targets = s.with_vault_id(vault, |v| {
            // A shared vault's devices include other members' (remove the member instead), and
            // its keys rotate through membership entries.
            if v.members()?.len() > 1 {
                return Err(ErrorCode::InvalidInput.into());
            }
            Ok(v.sync_targets()?)
        })?;
        let joins = targets
            .iter()
            .map(rs_pass_vault::SyncTarget::fetch_join)
            .collect::<rs_pass_vault::Result<Vec<_>>>()?;
        s.with_vault_id(vault, |v| {
            // A rekey or re-join swapped the account meanwhile: the join file is not for it.
            if s.generation() != generation {
                return Err(ErrorCode::Locked.into());
            }
            match v.revoke_after_joins(device, &joins) {
                Err(rs_pass_vault::Error::CannotRevoke(_)) => Err(ErrorCode::InvalidInput.into()),
                other => Ok(other?),
            }
        })?;
    }
    // Stored either way: a failed round (offline) shows in the vault's status like any other,
    // and the next one publishes the revocation.
    let _ = sync_once(s, vault);
    devices(s, vault)
}

pub(crate) fn devices(s: &Session, vault: VaultId) -> CommandResult<Vec<SyncDevice>> {
    s.with_vault_id(vault, |v| {
        Ok(v.devices()?
            .into_iter()
            .map(|d| SyncDevice {
                id: d.id.to_string(),
                name: d.name,
                platform: d.platform,
                added: iso(d.added),
                last_seen: d.last_seen.map(iso),
                current: d.current,
                revoked: d.revoked,
            })
            .collect())
    })
}
