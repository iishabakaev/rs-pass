use rs_pass_diagnostics::Step;
use rs_pass_model::UrlRule;
use rs_pass_vault::{Settings as VaultSettings, Vault};
use serde::{Deserialize, Serialize};
use specta::Type;
use tauri::AppHandle;

use super::blocking;
use crate::error::{CommandResult, ErrorCode, command};
use crate::state::Session;

pub mod diagnostics;

#[derive(Debug, Clone, Serialize, Deserialize, Type)]
pub struct Settings {
    /// 0 = never.
    pub auto_lock_minutes: u32,
    /// 0 = never.
    pub clipboard_clear_seconds: u32,
    /// Phones: lock after this long in the background; 0 = at once, 4294967295 (`u32::MAX`) =
    /// never.
    pub background_lock_seconds: u32,
    /// Rule of new login URLs (`UrlRule::name`), every vault on this device.
    pub default_url_rule: String,
    /// Device-local opt-in for the online breach check.
    pub breach_check_enabled: bool,
    /// Device-local opt-in for website icons.
    pub favicons_enabled: bool,
}

/// Timers are stored in the vault (last known values while locked); breach opt-in per device.
#[tauri::command]
#[specta::specta]
pub async fn settings_get(app: AppHandle) -> CommandResult<Settings> {
    command(Step::Settings, async {
        blocking(app, |s| Ok(current(s))).await
    })
    .await
}

#[tauri::command]
#[specta::specta]
pub async fn settings_set(app: AppHandle, settings: Settings) -> CommandResult<()> {
    command(Step::Settings, async {
        blocking(app, move |s| save(s, &settings)).await
    })
    .await
}

/// Language of native dialogs (pairing, SSH approval), as chosen in the UI.
#[tauri::command]
#[specta::specta]
#[expect(
    clippy::needless_pass_by_value,
    reason = "Tauri deserializes command arguments into owned values"
)]
pub fn app_set_locale(app: AppHandle, locale: String) {
    crate::native_text::set_locale(&locale);
    #[cfg(desktop)]
    crate::quick::relabel(&app);
    #[cfg(mobile)]
    let _ = app;
}

pub(crate) fn save(s: &Session, settings: &Settings) -> CommandResult<()> {
    let stored = VaultSettings {
        auto_lock_minutes: settings.auto_lock_minutes,
        clipboard_clear_seconds: settings.clipboard_clear_seconds,
        background_lock_seconds: settings.background_lock_seconds,
    };
    let rule = UrlRule::from_name(&settings.default_url_rule).ok_or(ErrorCode::InvalidInput)?;
    s.with_vault(|v| Ok(v.set_settings(&stored)?))?;
    s.with_account(|a| {
        let ids: Vec<_> = a.vaults().iter().map(Vault::id).collect();
        for id in ids {
            if let Some(v) = a.vault(id) {
                v.set_default_url_rule(rule)?;
            }
        }
        Ok(())
    })?;
    s.remember_settings(stored);
    if !settings.favicons_enabled && s.prefs.get().favicons_enabled {
        s.favicons.clear();
        s.with_vault(super::favicons::forget_stored)?;
    }
    s.prefs.update(|p| {
        p.breach_check_enabled = settings.breach_check_enabled;
        p.favicons_enabled = settings.favicons_enabled;
    })
}

pub(crate) fn current(s: &Session) -> Settings {
    let stored = s.settings();
    Settings {
        auto_lock_minutes: stored.auto_lock_minutes,
        clipboard_clear_seconds: stored.clipboard_clear_seconds,
        background_lock_seconds: stored.background_lock_seconds,
        default_url_rule: s
            .with_vault(|v| Ok(v.default_url_rule()?))
            .unwrap_or_default()
            .name()
            .to_owned(),
        breach_check_enabled: s.prefs.get().breach_check_enabled,
        favicons_enabled: s.prefs.get().favicons_enabled,
    }
}
