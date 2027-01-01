//! Clipboard on mobile: the OS glue marks values sensitive and clears them after the delay if
//! still ours (`docs/tech/mobile.md` § Tauri plugin `rs-pass`).

use std::sync::OnceLock;
use std::time::Duration;

use rs_pass_tauri_plugin::Mobile;
use zeroize::Zeroizing;

use crate::error::{CommandResult, internal};

#[derive(Default)]
pub struct SecureClipboard {
    os: OnceLock<Mobile<tauri::Wry>>,
}

impl std::fmt::Debug for SecureClipboard {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SecureClipboard").finish_non_exhaustive()
    }
}

impl SecureClipboard {
    pub fn attach(&self, os: Mobile<tauri::Wry>) {
        let _ = self.os.set(os);
    }

    /// Writes `value`; the OS glue clears it after `clear_after` unless replaced. Zero = never.
    #[expect(
        clippy::needless_pass_by_value,
        reason = "same signature as the desktop clipboard; dropped (zeroized) here"
    )]
    pub fn copy(&self, value: Zeroizing<String>, clear_after: Duration) -> CommandResult<()> {
        let os = self
            .os
            .get()
            .ok_or_else(|| internal(&std::io::Error::other("clipboard not ready")))?;
        os.clipboard_copy(&value, clear_after)
            .map_err(|e| internal(&e))
    }

    /// Clears the clipboard if it still holds a value we wrote (on lock).
    pub fn clear_own(&self) {
        if let Some(os) = self.os.get() {
            let _ = os.clipboard_clear_own();
        }
    }
}
