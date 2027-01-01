//! Native confirmation dialogs for approvals that a script in the webview must not be able to
//! give (extension pairing, P2P pairing codes): answered only by a click in the OS dialog.

use std::sync::mpsc;
use std::sync::{Mutex, PoisonError};
use std::time::Duration;

use tauri::{AppHandle, Manager};
use tauri_plugin_dialog::{
    DialogExt, MessageDialogButtons, MessageDialogKind, MessageDialogResult,
};

/// One approval dialog at a time; the next one waits for its turn.
static TURN: Mutex<()> = Mutex::new(());

pub(crate) struct Confirm<'a> {
    pub title: &'a str,
    pub message: String,
    pub allow: &'a str,
    pub deny: &'a str,
}

/// `true` only for a click on `allow`. Closing, a timeout or any other answer denies; a late
/// answer after `timeout` is ignored.
pub(crate) fn confirm(app: &AppHandle, confirm: Confirm<'_>, timeout: Duration) -> bool {
    confirm_unless(app, confirm, timeout, || false)
}

/// [`confirm`], but denied without a dialog when `stale()` holds once it is this request's
/// turn (its requester has given up while another dialog was open).
pub(crate) fn confirm_unless(
    app: &AppHandle,
    confirm: Confirm<'_>,
    timeout: Duration,
    stale: impl FnOnce() -> bool,
) -> bool {
    let _turn = TURN.lock().unwrap_or_else(PoisonError::into_inner);
    if stale() {
        return false;
    }
    if let Some(window) = app.get_webview_window("main") {
        #[cfg(desktop)]
        let _ = window.unminimize();
        let _ = window.set_focus();
    }
    let (tx, rx) = mpsc::channel();
    let allow = confirm.allow.to_owned();
    app.dialog()
        .message(confirm.message)
        .title(confirm.title)
        .kind(MessageDialogKind::Warning)
        // Deny in the cancel slot: Esc and closing report it.
        .buttons(MessageDialogButtons::OkCancelCustom(
            allow.clone(),
            confirm.deny.to_owned(),
        ))
        .show_with_result(move |result| {
            let _ = tx.send(result);
        });
    rx.recv_timeout(timeout)
        .is_ok_and(|result| is_allow(&result, &allow))
}

fn is_allow(result: &MessageDialogResult, allow: &str) -> bool {
    matches!(result, MessageDialogResult::Custom(label) if label == allow)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_the_allow_label_approves() {
        let custom = |s: &str| MessageDialogResult::Custom(s.to_owned());
        assert!(is_allow(&custom("Allow"), "Allow"));
        assert!(!is_allow(&custom("Deny"), "Allow"));
        assert!(!is_allow(&MessageDialogResult::Ok, "Allow"));
        assert!(!is_allow(&MessageDialogResult::Cancel, "Allow"));
    }
}
