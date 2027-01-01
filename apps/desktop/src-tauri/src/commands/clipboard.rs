use std::time::Duration;

use rs_pass_diagnostics::Step;
use tauri::AppHandle;
use zeroize::Zeroizing;

use super::blocking;
use crate::error::{CommandResult, command};

/// Copies a value the user already sees (e.g. a generated password); cleared like item secrets.
#[tauri::command]
#[specta::specta]
pub async fn clipboard_copy(app: AppHandle, value: String) -> CommandResult<()> {
    command(Step::Get, async {
        let value = Zeroizing::new(value);
        blocking(app, move |s| {
            let delay = Duration::from_secs(s.settings().clipboard_clear_seconds.into());
            s.clipboard.copy(value, delay)
        })
        .await
    })
    .await
}
