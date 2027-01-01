//! Explicit HOTP consumption: persist first, then copy without exposing the code to IPC.

use std::time::Duration;

use rs_pass_diagnostics::Step;
use rs_pass_model::ItemKind;
use rs_pass_vault::{CustomHotpField, SelectedHotpField};
use secrecy::ExposeSecret as _;
use serde::Serialize;
use specta::Type;
use tauri::AppHandle;
use zeroize::Zeroizing;

use crate::commands::items::ItemKey;
use crate::commands::{blocking, items};
use crate::error::{CommandResult, ErrorCode, command};
use crate::item_view::CustomHotpSource;
use crate::state::Session;

#[derive(Debug, Serialize, Type)]
pub struct HotpTransferDevice {
    id: String,
    name: Option<String>,
}

#[derive(Debug, Serialize, Type)]
pub struct HotpAuthorityView {
    device: HotpTransferDevice,
    current: bool,
    /// Available built-in or standalone code, excluding exhausted counters.
    primary: bool,
    /// Available custom fields on this item.
    custom: Vec<CustomHotpSource>,
    targets: Vec<HotpTransferDevice>,
}

#[tauri::command]
#[specta::specta]
pub async fn totp_hotp_authority(app: AppHandle, id: String) -> CommandResult<HotpAuthorityView> {
    command(Step::Totp, async {
        let id = ItemKey::parse(&id)?;
        blocking(app, move |s| authority(s, id)).await
    })
    .await
}

fn authority(s: &Session, id: impl Into<ItemKey>) -> CommandResult<HotpAuthorityView> {
    id.into().with(s, |vault, id| {
        let owner = vault.hotp_authority(id)?;
        let found = vault
            .devices()?
            .into_iter()
            .find(|device| device.id == owner);
        let targets = vault.hotp_transfer_targets(id)?;
        let current = targets.is_some();
        let item = vault.get(id)?;
        let standalone = matches!(item.kind, ItemKind::Totp(_));
        let primary = current
            && vault.can_generate_hotp(id, standalone.then_some(SelectedHotpField::Standalone))?;
        let mut custom = Vec::new();
        if current {
            for field in &item.custom {
                let Some(source) = crate::item_view::custom_hotp_source(&item, field) else {
                    continue;
                };
                let selected = if matches!(item.kind, ItemKind::Login(_)) {
                    SelectedHotpField::LoginCustom(source.parse()?)
                } else {
                    SelectedHotpField::OtherCustom(source.parse()?)
                };
                if vault.can_generate_hotp(id, Some(selected))? {
                    custom.push(source);
                }
            }
        }
        Ok(HotpAuthorityView {
            current,
            primary,
            custom,
            device: HotpTransferDevice {
                id: owner.to_string(),
                name: found.and_then(|device| device.name),
            },
            targets: targets
                .unwrap_or_default()
                .into_iter()
                .map(|device| HotpTransferDevice {
                    id: device.id.to_string(),
                    name: device.name,
                })
                .collect(),
        })
    })
}

#[tauri::command]
#[specta::specta]
pub async fn totp_transfer_hotp(app: AppHandle, id: String, device: String) -> CommandResult<()> {
    command(Step::Totp, async {
        let id = ItemKey::parse(&id)?;
        let device = device.parse().map_err(|_| ErrorCode::InvalidInput)?;
        blocking(app, move |s| {
            id.with(s, |vault, id| Ok(vault.transfer_hotp(id, device)?))?;
            s.sync.request();
            Ok(())
        })
        .await
    })
    .await
}

#[tauri::command]
#[specta::specta]
pub async fn totp_consume_hotp(app: AppHandle, id: String) -> CommandResult<()> {
    command(Step::Totp, async {
        let id = ItemKey::parse(&id)?;
        items::guarded_secret(app, id.item, move |s| {
            consume_and_copy(s, id, |value, delay| s.clipboard.copy(value, delay))?;
            items::record_use(
                s,
                id,
                rs_pass_vault::ActivityAction::Copied,
                rs_pass_vault::ActivitySource::App,
            );
            Ok(())
        })
        .await
    })
    .await
}

#[tauri::command]
#[specta::specta]
pub async fn totp_consume_custom_hotp(
    app: AppHandle,
    id: String,
    source: CustomHotpSource,
) -> CommandResult<()> {
    command(Step::Totp, async {
        let id = ItemKey::parse(&id)?;
        source.parse()?;
        items::guarded_secret(app, id.item, move |s| {
            consume_from_and_copy(s, id, Some(source.parse()?), |value, delay| {
                s.clipboard.copy(value, delay)
            })?;
            items::record_use(
                s,
                id,
                rs_pass_vault::ActivityAction::Copied,
                rs_pass_vault::ActivitySource::App,
            );
            Ok(())
        })
        .await
    })
    .await
}

pub(crate) fn consume_and_copy(
    s: &Session,
    id: impl Into<ItemKey>,
    copy: impl FnOnce(Zeroizing<String>, Duration) -> CommandResult<()>,
) -> CommandResult<()> {
    consume_from_and_copy(s, id, None, copy)
}

pub(crate) fn consume_from_and_copy(
    s: &Session,
    id: impl Into<ItemKey>,
    source: Option<CustomHotpField<'_>>,
    copy: impl FnOnce(Zeroizing<String>, Duration) -> CommandResult<()>,
) -> CommandResult<()> {
    let id = id.into();
    let delay = Duration::from_secs(s.settings().clipboard_clear_seconds.into());
    id.with(s, |v, id| {
        let code = match source {
            Some(field) => v.consume_custom_hotp(id, field),
            None => v.consume_hotp(id),
        }
        .map_err(|error| match error {
            rs_pass_vault::Error::NoHotp => ErrorCode::NotFound.into(),
            other => crate::error::CommandError::from(other),
        })?;
        // Keep the account locked through delivery so a concurrent session lock clears
        // this clipboard write. The committed counter cannot roll back if copying fails.
        copy(Zeroizing::new(code.value.expose_secret().to_owned()), delay)
    })?;
    items::mark_used(s, id);
    Ok(())
}

#[cfg(test)]
mod tests;
