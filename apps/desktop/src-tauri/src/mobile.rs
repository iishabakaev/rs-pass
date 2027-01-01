//! Mobile shell glue (`docs/tech/mobile.md`): data dir, background auto-lock, OS key stores.

mod biometric;
pub mod clipboard;
pub mod locked;
#[cfg(target_os = "android")]
mod sync_folder;
#[cfg(target_os = "android")]
mod tls;
pub mod widget;

use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

use tauri::{AppHandle, Manager, Window, WindowEvent};

use rs_pass_tauri_plugin::MobileExt;

pub use crate::background::Background;
use crate::biometric::HardwareKeyStore;
use crate::state::Session;

/// Android: app-private data dir. iOS: the app group container, shared with the autofill
/// extension; app data dir when the entitlement is missing (unsigned simulator builds).
pub fn data_dir(app: &AppHandle) -> tauri::Result<PathBuf> {
    if cfg!(target_os = "ios")
        && let Ok(dir) = app.rs_pass().app_group_dir()
    {
        return Ok(dir.join("rs-pass"));
    }
    app.path().app_data_dir()
}

/// Android Keystore / iOS Keychain through the plugin.
pub fn biometric_store(app: &AppHandle) -> Box<dyn HardwareKeyStore> {
    Box::new(biometric::PluginStore(app.rs_pass()))
}

pub fn setup(app: &AppHandle, data: &Path) {
    if let Err(e) = std::fs::create_dir_all(data) {
        let _ = crate::error::CommandError::caused(crate::error::ErrorCode::Internal, &e)
            .at(rs_pass_diagnostics::Step::Settings);
    }
    let plugin = app.rs_pass();
    #[cfg(target_os = "android")]
    rs_pass_sync_client::document_tree::register(sync_folder::SyncFolder(plugin.clone()));
    #[cfg(target_os = "ios")]
    {
        rs_pass_sync_p2p::set_ios_multicast_enabled(plugin.ios_multicast_enabled());
        crate::commands::transfer::exchange::ios::listen(app);
    }
    widget::listen(app);
    app.state::<Session>().clipboard.attach(plugin);
}

/// Activity paused / resumed (Android), resign active / enter foreground (iOS); see
/// [`Background`].
pub fn on_window_event(window: &Window, event: &WindowEvent) {
    let app = window.app_handle();
    let background = app.state::<Background>();
    match event {
        WindowEvent::Suspended => background.suspended(now_ms()),
        WindowEvent::Resumed if background.resumed(now_ms(), background_lock(app)) => {
            crate::autolock::lock(app);
        }
        _ => {}
    }
}

/// When time in the background locks (last known settings while locked); `None` = never
/// ([`crate::background::lock_after`]).
pub fn background_lock(app: &AppHandle) -> Option<std::time::Duration> {
    let session = app.state::<Session>();
    crate::background::lock_after(&session.settings(), session.since_activity())
}

pub fn now_ms() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| i64::try_from(d.as_millis()).unwrap_or(i64::MAX))
}

/// `(supported, enabled)`; errors count as unsupported.
pub fn autofill_status(app: &AppHandle) -> (bool, bool) {
    app.rs_pass()
        .autofill_status()
        .map_or((false, false), |s| (s.supported, s.enabled))
}

pub fn open_autofill_settings(app: &AppHandle) -> crate::error::CommandResult<()> {
    app.rs_pass()
        .autofill_open_settings()
        .map_err(|e| crate::error::internal(&e))
}
