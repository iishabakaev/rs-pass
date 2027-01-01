//! OS autofill providers on mobile (`docs/product/mobile.md` § Autofill): provider state and the
//! device setting for locked suggestions (also used by the desktop browser bridge).

use rs_pass_diagnostics::Step;
use serde::Serialize;
use specta::Type;
use tauri::AppHandle;

use super::blocking;
use crate::error::{CommandResult, command};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Type)]
#[serde(rename_all = "snake_case")]
pub enum Platform {
    Desktop,
    Android,
    Ios,
}

#[derive(Debug, Clone, Copy, Serialize, Type)]
pub struct AutofillInfo {
    pub platform: Platform,
    /// The OS offers credential providers to this app.
    pub supported: bool,
    /// rs-pass is the selected autofill provider.
    pub enabled: bool,
    /// Device setting: matching logins show while locked (index tier only).
    pub suggest_locked: bool,
}

const PLATFORM: Platform = if cfg!(target_os = "android") {
    Platform::Android
} else if cfg!(target_os = "ios") {
    Platform::Ios
} else {
    Platform::Desktop
};

#[tauri::command]
#[specta::specta]
pub async fn autofill_info(app: AppHandle) -> CommandResult<AutofillInfo> {
    command(Step::Settings, async {
        let handle = app.clone();
        blocking(app, move |s| {
            let suggest_locked = !s.prefs.get().suggest_locked_off;
            #[cfg(mobile)]
            let (supported, enabled) = crate::mobile::autofill_status(&handle);
            #[cfg(desktop)]
            let (supported, enabled) = {
                let _ = &handle;
                (false, false)
            };
            Ok(AutofillInfo {
                platform: PLATFORM,
                supported,
                enabled,
                suggest_locked,
            })
        })
        .await
    })
    .await
}

/// Opens the OS screen that selects the autofill provider.
#[tauri::command]
#[specta::specta]
pub async fn autofill_open_settings(app: AppHandle) -> CommandResult<()> {
    command(Step::Settings, async {
        #[cfg(mobile)]
        return crate::mobile::open_autofill_settings(&app);
        #[cfg(desktop)]
        {
            let _ = app;
            Err(crate::error::ErrorCode::AutofillUnavailable.into())
        }
    })
    .await
}

/// Off: deletes mobile indexes/key or drops desktop locked access. Desktop re-seals at lock.
#[tauri::command]
#[specta::specta]
pub async fn autofill_set_suggest_locked(app: AppHandle, enabled: bool) -> CommandResult<()> {
    command(Step::Settings, async {
        let handle = app.clone();
        blocking(app, move |s| {
            s.prefs.update(|p| p.suggest_locked_off = !enabled)?;
            #[cfg(mobile)]
            crate::mobile::locked::refresh(&handle, s)?;
            #[cfg(desktop)]
            {
                let _ = handle;
                if !enabled {
                    s.clear_locked_indexes();
                }
            }
            Ok(())
        })
        .await
    })
    .await
}
