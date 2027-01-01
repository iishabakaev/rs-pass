//! Hooks for `mise run e2e:extension` and `e2e:desktop` (feature `e2e`, never in release builds).

use std::path::PathBuf;

use rs_pass_bridge::PairToken;
use secrecy::SecretString;
use tauri::{AppHandle, Manager};

use crate::state::Session;

/// Unlocks with `RS_PASS_E2E_PASSWORD` + `RS_PASS_E2E_SECRET_KEY` and hides the window.
/// Without them (GUI tests) the window stays visible and locked.
pub fn unlock_from_env(app: &AppHandle) {
    let (Ok(password), Ok(key)) = (
        std::env::var("RS_PASS_E2E_PASSWORD"),
        std::env::var("RS_PASS_E2E_SECRET_KEY"),
    ) else {
        return;
    };
    if let Some(window) = app.get_webview_window("main") {
        let _ = window.hide();
    }
    let session = app.state::<Session>();
    let key = SecretString::from(key);
    match crate::commands::vault::unlock(&session, &SecretString::from(password), Some(&key)) {
        Ok(()) => {
            crate::sync::after_unlock(app);
            println!("rs-pass-e2e: unlocked");
        }
        Err(e) => println!("rs-pass-e2e: unlock failed: {:?}", e.code),
    }
}

/// `RS_PASS_E2E_SYNC_FOLDER` answers the folder pickers (sync, join shared vault): native dialogs
/// can't be driven.
pub fn sync_folder() -> Option<PathBuf> {
    std::env::var_os("RS_PASS_E2E_SYNC_FOLDER").map(PathBuf::from)
}

/// Code the extension E2E uses for a pairing the "user" denies; any other code is approved
/// without a dialog (native dialogs can't be driven).
pub const DENIED_PAIR_CODE: &str = "000000";

pub fn pairing(app: &AppHandle, origin: &str, browser: &str, code: &str) -> Option<PairToken> {
    if code == DENIED_PAIR_CODE {
        return None;
    }
    crate::pairing::remember(app, origin, browser)
}
